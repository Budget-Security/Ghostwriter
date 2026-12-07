"""Budget Security: project read/write service tokens.

A project read/write token lets one integration read a single project and create and
update its reports, reported findings, evidence and tags. It is minted over GraphQL by
``generateProjectToken`` and, unless an expiry is given, lasts until the end of the day
after the project's end date. When the end date moves, the ``ProjectUpdate`` event
trigger moves the expiry of the tokens that still follow it.

Kept in its own module so merges of upstream Ghostwriter do not collide with it.
"""

# Standard Libraries
import logging
from datetime import date, datetime, time, timedelta
from http import HTTPStatus

# Django Imports
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import Q
from django.http import JsonResponse
from django.utils import timezone as django_timezone

# Ghostwriter Libraries
from ghostwriter.api import utils
from ghostwriter.api.forms import validate_token_max_lifetime
from ghostwriter.api.models import (
    ServicePrincipal,
    ServiceToken,
    ServiceTokenPermission,
    ServiceTokenPreset,
)
from ghostwriter.api.views import (
    GraphqlGenerateOplogToken,
    HasuraEventView,
)
from ghostwriter.commandcenter.models import GeneralConfiguration
from ghostwriter.rolodex.models import Project

logger = logging.getLogger(__name__)

User = get_user_model()

# Days a token stays valid after the project's end date.
PROJECT_TOKEN_GRACE_DAYS = 1


def end_of_day(day: date) -> datetime:
    """Return an aware datetime for the end of the given server-local day."""
    return django_timezone.make_aware(datetime.combine(day, time.max))


def default_project_token_expiry(end_date: date) -> datetime:
    """Expiry of a project token that follows the project's end date."""
    return min(
        end_of_day(end_date + timedelta(days=PROJECT_TOKEN_GRACE_DAYS)),
        GeneralConfiguration.get_solo().token_max_expiry_date(),
    )


def _parse_date(value) -> date | None:
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        try:
            return date.fromisoformat(value[:10])
        except ValueError:
            return None
    return None


def sync_project_token_expiry(
    project_id: int, old_end_date: date, new_end_date: date
) -> int:
    """
    Move the expiry of a project's read/write tokens after its end date changed.

    Only tokens whose expiry still equals the default for the old end date are moved:
    an expiry someone set by hand is left alone. Revoked tokens are never touched.
    Returns the number of tokens updated.
    """
    if old_end_date == new_end_date:
        return 0
    old_expiry = default_project_token_expiry(old_end_date)
    new_expiry = default_project_token_expiry(new_end_date)
    token_ids = (
        ServiceTokenPermission.objects.filter(
            resource_type=ServiceTokenPermission.ResourceType.PROJECT,
            resource_id=project_id,
            action__in=(
                ServiceTokenPermission.Action.CREATE,
                ServiceTokenPermission.Action.UPDATE,
            ),
        )
        .values_list("token_id", flat=True)
        .distinct()
    )
    updated = ServiceToken.objects.filter(
        pk__in=token_ids, revoked=False, expiry_date=old_expiry
    ).update(expiry_date=new_expiry)
    if updated:
        logger.info(
            "Moved the expiry of %s project token(s) for project %s to %s",
            updated,
            project_id,
            new_expiry.isoformat(),
        )
    return updated


class GraphqlGenerateProjectToken(GraphqlGenerateOplogToken):
    """Issue a read/create/update service token scoped to one editable project."""

    required_inputs = ["projectId", "servicePrincipalName", "tokenName"]

    def _unauthorized(self) -> JsonResponse:
        return JsonResponse(
            utils.generate_hasura_error_payload("Unauthorized access", "Unauthorized"),
            status=HTTPStatus.UNAUTHORIZED,
        )

    def _bad_request(self, message: str) -> JsonResponse:
        return JsonResponse(
            utils.generate_hasura_error_payload(message, "InvalidRequestBody"),
            status=HTTPStatus.BAD_REQUEST,
        )

    def post(self, request, *args, **kwargs):
        # Minting a credential needs a long-lived, revocable caller identity.
        if self.api_key_obj is None:
            return self._unauthorized()

        action_input = self.input
        if not isinstance(action_input, dict):
            return self._bad_request("Invalid action input")

        project_id = action_input["projectId"]
        if (
            not isinstance(project_id, int)
            or isinstance(project_id, bool)
            or project_id <= 0
        ):
            return self._bad_request("Invalid project ID")

        service_principal_name = self._normalize_name(
            action_input["servicePrincipalName"]
        )
        if service_principal_name is None:
            return self._bad_request("Invalid service principal name")

        token_name = self._normalize_name(action_input["tokenName"])
        if token_name is None:
            return self._bad_request("Invalid token name")

        user = self.api_key_obj.user
        try:
            project = Project.objects.get(pk=project_id)
        except Project.DoesNotExist:
            return self._unauthorized()
        if not project.user_can_edit(user):
            return self._unauthorized()

        requested_expiry_date = action_input.get("expiryDate")
        if requested_expiry_date is None:
            expiry_date = default_project_token_expiry(project.end_date)
        elif (
            isinstance(requested_expiry_date, str) and len(requested_expiry_date) == 10
        ):
            try:
                expiry_day = date.fromisoformat(requested_expiry_date)
            except ValueError:
                return self._invalid_expiry_response()
            expiry_date = end_of_day(expiry_day)
            try:
                validate_token_max_lifetime(expiry_date)
            except ValidationError:
                return self._invalid_expiry_response()
        else:
            return self._invalid_expiry_response()

        if expiry_date <= django_timezone.now():
            return self._invalid_expiry_response()

        permissions = ServiceToken.build_permissions_for_preset(
            ServiceTokenPreset.PROJECT_RW, project_id=project.pk
        )
        expected_permissions = {
            (
                str(permission["resource_type"]),
                permission["resource_id"],
                str(permission["action"]),
            )
            for permission in permissions
        }

        with transaction.atomic():
            # Lock the user row to serialize principal creation and token rotation
            # for this requesting user.
            user = User.objects.select_for_update().get(pk=user.pk)
            if not user.is_active:
                return self._unauthorized()

            service_principal = (
                ServicePrincipal.objects.filter(
                    name__iexact=service_principal_name,
                    active=True,
                    created_by=user,
                )
                .order_by("pk")
                .first()
            )
            if service_principal is None:
                service_principal = ServicePrincipal.objects.create(
                    name=service_principal_name,
                    service_type=ServicePrincipal.ServiceType.INTEGRATION,
                    created_by=user,
                )

            token = None
            usable_tokens = (
                ServiceToken.objects.select_for_update()
                .filter(
                    name=token_name,
                    created_by=user,
                    service_principal=service_principal,
                    revoked=False,
                )
                .filter(
                    Q(expiry_date__isnull=True)
                    | Q(expiry_date__gte=django_timezone.now())
                )
                .prefetch_related("permissions")
                .order_by("-created", "-pk")
            )
            for candidate in usable_tokens:
                if self._has_expected_permissions(candidate, expected_permissions):
                    token = candidate
                    break

            if token is None:
                token, token_value = ServiceToken.objects.create_token(
                    name=token_name,
                    created_by=user,
                    service_principal=service_principal,
                    expiry_date=expiry_date,
                    permissions=permissions,
                )
            else:
                # Same name, principal and scope: rotate the secret in place.
                _, token_value = ServiceToken.objects.generate_token(token)
                token.expiry_date = expiry_date
                token.save(
                    update_fields=[
                        "token_prefix",
                        "secret_hash",
                        "last_used_at",
                        "expiry_date",
                    ]
                )

        return JsonResponse(
            {"token": token_value, "expires": expiry_date.isoformat()},
            status=self.status,
        )


class GraphqlProjectUpdateEvent(HasuraEventView):
    """Event webhook that keeps project token expiry in step with the end date."""

    def post(self, request, *args, **kwargs):
        old_data = self.old_data or {}
        new_data = self.new_data or {}
        old_end_date = _parse_date(old_data.get("end_date"))
        new_end_date = _parse_date(new_data.get("end_date"))
        project_id = new_data.get("id")
        if project_id is not None and old_end_date and new_end_date:
            sync_project_token_expiry(int(project_id), old_end_date, new_end_date)
        return JsonResponse(self.data, status=self.status)

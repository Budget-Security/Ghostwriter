"""Tests for Budget Security's project read/write service tokens."""

# Standard Libraries
import base64
import json
import logging
from datetime import timedelta
from http import HTTPStatus

# Django Imports
from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import connection
from django.test import Client, TestCase
from django.urls import reverse
from django.utils import timezone

# Ghostwriter Libraries
from ghostwriter.api.models import (
    APIKey,
    ServicePrincipal,
    ServiceToken,
    ServiceTokenPermission,
    ServiceTokenPreset,
)
from ghostwriter.api.project_tokens import (
    default_project_token_expiry,
    end_of_day,
    sync_project_token_expiry,
)
from ghostwriter.factories import (
    ProjectAssignmentFactory,
    ProjectFactory,
    ReportFactory,
    ReportFindingLinkFactory,
    UserFactory,
)

logging.disable(logging.CRITICAL)

PASSWORD = "SuperNaturalReporting!"
ACTION_SECRET = settings.HASURA_ACTION_SECRET

READ = ServiceTokenPermission.Action.READ.value
CREATE = ServiceTokenPermission.Action.CREATE.value
UPDATE = ServiceTokenPermission.Action.UPDATE.value


def future_project(**kwargs):
    today = timezone.localdate()
    return ProjectFactory(
        start_date=today, end_date=today + timedelta(days=10), **kwargs
    )


def make_project_rw_token(user, project, name="Runner token", expiry_date=None):
    principal = ServicePrincipal.objects.create(
        name=f"Runner {project.pk} {name}",
        service_type=ServicePrincipal.ServiceType.INTEGRATION,
        created_by=user,
    )
    return ServiceToken.objects.create_token(
        name=name,
        created_by=user,
        service_principal=principal,
        expiry_date=expiry_date,
        permissions=ServiceToken.build_permissions_for_preset(
            ServiceTokenPreset.PROJECT_RW, project_id=project.pk
        ),
    )


def write_access_rows(token):
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT project_id, action FROM api_service_token_project_write_access "
            "WHERE token_id = %s ORDER BY action",
            [token.pk],
        )
        return cursor.fetchall()


class ProjectRwPresetTests(TestCase):
    """The preset, its permission rows and the checks around them."""

    @classmethod
    def setUpTestData(cls):
        cls.user = UserFactory(password=PASSWORD, role="user", is_active=True)
        cls.project = future_project()
        cls.other_project = future_project()
        ProjectAssignmentFactory(project=cls.project, operator=cls.user)

    def test_preset_builds_read_create_update_for_one_project(self):
        permissions = ServiceToken.build_permissions_for_preset(
            ServiceTokenPreset.PROJECT_RW, project_id=self.project.pk
        )

        self.assertEqual(
            {(str(p["resource_type"]), p["resource_id"], str(p["action"])) for p in permissions},
            {
                ("project", self.project.pk, READ),
                ("project", self.project.pk, CREATE),
                ("project", self.project.pk, UPDATE),
            },
        )

    def test_preset_requires_exactly_one_project(self):
        with self.assertRaises(ValueError):
            ServiceToken.build_permissions_for_preset(ServiceTokenPreset.PROJECT_RW)
        with self.assertRaises(ValueError):
            ServiceToken.build_permissions_for_preset(
                ServiceTokenPreset.PROJECT_RW,
                project_id=self.project.pk,
                all_accessible_projects=True,
            )

    def test_token_reports_the_project_rw_preset(self):
        token, _ = make_project_rw_token(self.user, self.project)

        self.assertEqual(token.get_token_preset(), ServiceTokenPreset.PROJECT_RW)
        self.assertEqual(
            token.get_scope_display(), f"Project #{self.project.pk} (Read/Write)"
        )
        self.assertEqual(token.get_hasura_scope()["preset"], "project_rw")

    def test_read_only_token_is_still_project_read(self):
        principal = ServicePrincipal.objects.create(
            name="Reader",
            service_type=ServicePrincipal.ServiceType.INTEGRATION,
            created_by=self.user,
        )
        token, _ = ServiceToken.objects.create_token(
            name="Reader token",
            created_by=self.user,
            service_principal=principal,
            permissions=ServiceToken.build_permissions_for_preset(
                ServiceTokenPreset.PROJECT_READ, project_id=self.project.pk
            ),
        )

        self.assertEqual(token.get_token_preset(), ServiceTokenPreset.PROJECT_READ)
        self.assertFalse(token.has_permission("project", CREATE, self.project.pk))
        self.assertEqual(token.get_current_project_write_ids(UPDATE), [])
        self.assertEqual(write_access_rows(token), [])

    def test_project_delete_permission_is_rejected(self):
        token, _ = make_project_rw_token(self.user, self.project)

        with self.assertRaises(ValidationError):
            ServiceTokenPermission.objects.create(
                token=token,
                resource_type=ServiceTokenPermission.ResourceType.PROJECT,
                resource_id=self.project.pk,
                action=ServiceTokenPermission.Action.DELETE,
            )

    def test_write_permission_covers_only_the_granted_project(self):
        token, _ = make_project_rw_token(self.user, self.project)

        self.assertTrue(token.has_permission("project", CREATE, self.project.pk))
        self.assertTrue(token.has_permission("project", UPDATE, self.project.pk))
        self.assertFalse(token.has_permission("project", CREATE, self.other_project.pk))
        self.assertEqual(token.get_current_project_write_ids(CREATE), [self.project.pk])

    def test_write_access_view_lists_create_and_update(self):
        token, _ = make_project_rw_token(self.user, self.project)

        self.assertEqual(
            write_access_rows(token),
            [(self.project.pk, CREATE), (self.project.pk, UPDATE)],
        )

    def test_write_access_ends_with_expiry_and_revocation(self):
        expired, _ = make_project_rw_token(
            self.user,
            self.project,
            name="Expired",
            expiry_date=timezone.now() - timedelta(minutes=1),
        )
        revoked, _ = make_project_rw_token(self.user, self.project, name="Revoked")
        ServiceToken.objects.revoke_token(revoked)

        self.assertEqual(write_access_rows(expired), [])
        self.assertEqual(write_access_rows(revoked), [])

    def test_write_access_ends_when_the_creator_loses_the_project(self):
        token, token_value = make_project_rw_token(self.user, self.project)
        self.project.projectassignment_set.all().delete()

        self.assertEqual(write_access_rows(token), [])
        self.assertFalse(token.has_permission("project", CREATE, self.project.pk))
        # Every grant is stale, so validation prunes them all and rejects the token.
        with self.assertRaises(ServiceToken.DoesNotExist):
            ServiceToken.objects.get_valid_from_token(token_value)
        self.assertFalse(token.permissions.exists())


class GraphqlGenerateProjectTokenTests(TestCase):
    """Tests for the ``generateProjectToken`` action."""

    @classmethod
    def setUpTestData(cls):
        cls.user = UserFactory(password=PASSWORD, role="user", is_active=True)
        cls.outsider = UserFactory(password=PASSWORD, role="user", is_active=True)
        cls.project = future_project()
        ProjectAssignmentFactory(project=cls.project, operator=cls.user)
        _, cls.user_key = APIKey.objects.create_token(user=cls.user, name="Minting key")
        _, cls.outsider_key = APIKey.objects.create_token(
            user=cls.outsider, name="Outsider key"
        )
        cls.uri = reverse("api:graphql_generate_project_token")

    def setUp(self):
        self.client = Client()

    def generate(self, bearer, **overrides):
        action_input = {
            "projectId": self.project.pk,
            "servicePrincipalName": "Engagement runner",
            "tokenName": f"Project {self.project.pk} runner",
        }
        action_input.update(overrides)
        action_input = {k: v for k, v in action_input.items() if v is not None}
        return self.client.post(
            self.uri,
            json.dumps({"input": action_input}),
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {bearer}",
            HTTP_HASURA_ACTION_SECRET=ACTION_SECRET,
        )

    def test_mints_a_project_rw_token_expiring_the_day_after_project_end(self):
        response = self.generate(self.user_key)

        self.assertEqual(response.status_code, HTTPStatus.OK)
        body = response.json()
        token = ServiceToken.objects.get_valid_from_token(body["token"])
        expected_expiry = end_of_day(self.project.end_date + timedelta(days=1))
        self.assertEqual(token.get_token_preset(), ServiceTokenPreset.PROJECT_RW)
        self.assertEqual(token.get_allowed_project_ids(), [self.project.pk])
        self.assertEqual(token.expiry_date, expected_expiry)
        self.assertEqual(body["expires"], expected_expiry.isoformat())
        self.assertEqual(token.created_by, self.user)
        self.assertEqual(token.service_principal.name, "Engagement runner")

    def test_explicit_expiry_date_is_used(self):
        day = timezone.localdate() + timedelta(days=3)

        response = self.generate(self.user_key, expiryDate=day.isoformat())

        self.assertEqual(response.status_code, HTTPStatus.OK)
        token = ServiceToken.objects.get_valid_from_token(response.json()["token"])
        self.assertEqual(token.expiry_date, end_of_day(day))

    def test_repeat_call_rotates_the_same_token(self):
        first = self.generate(self.user_key).json()["token"]
        second = self.generate(self.user_key).json()["token"]

        self.assertNotEqual(first, second)
        self.assertEqual(ServiceToken.objects.count(), 1)
        with self.assertRaises(ServiceToken.DoesNotExist):
            ServiceToken.objects.get_valid_from_token(first)
        ServiceToken.objects.get_valid_from_token(second)

    def test_requires_an_api_key(self):
        _, service_token = make_project_rw_token(self.user, self.project, name="Other")

        response = self.generate(service_token)

        self.assertIn(
            response.status_code, (HTTPStatus.UNAUTHORIZED, HTTPStatus.FORBIDDEN)
        )
        self.assertEqual(ServiceToken.objects.count(), 1)

    def test_rejects_a_user_who_cannot_edit_the_project(self):
        response = self.generate(self.outsider_key)

        self.assertEqual(response.status_code, HTTPStatus.UNAUTHORIZED)
        self.assertFalse(ServiceToken.objects.exists())

    def test_rejects_an_unknown_project(self):
        response = self.generate(self.user_key, projectId=999999)

        self.assertEqual(response.status_code, HTTPStatus.UNAUTHORIZED)

    def test_rejects_invalid_input(self):
        for overrides in (
            {"projectId": "7"},
            {"projectId": True},
            {"projectId": 0},
            {"tokenName": "  "},
            {"servicePrincipalName": "x" * 256},
            {"expiryDate": "tomorrow"},
            {"expiryDate": "2001-01-01"},
        ):
            with self.subTest(overrides=overrides):
                response = self.generate(self.user_key, **overrides)
                self.assertEqual(response.status_code, HTTPStatus.BAD_REQUEST)
        self.assertFalse(ServiceToken.objects.exists())

    def test_rejects_a_project_that_ended_before_yesterday(self):
        today = timezone.localdate()
        ended = ProjectFactory(
            start_date=today - timedelta(days=30), end_date=today - timedelta(days=5)
        )
        ProjectAssignmentFactory(project=ended, operator=self.user)

        response = self.generate(self.user_key, projectId=ended.pk)

        self.assertEqual(response.status_code, HTTPStatus.BAD_REQUEST)


class ProjectTokenExpirySyncTests(TestCase):
    """The token expiry follows the project's end date."""

    @classmethod
    def setUpTestData(cls):
        cls.user = UserFactory(password=PASSWORD, role="user", is_active=True)
        cls.project = future_project()
        ProjectAssignmentFactory(project=cls.project, operator=cls.user)
        cls.uri = reverse("api:graphql_project_update_event")

    def setUp(self):
        self.client = Client()
        self.old_end = self.project.end_date
        self.new_end = self.old_end + timedelta(days=7)

    def post_event(self, old_end, new_end, secret=ACTION_SECRET):
        row = {"id": self.project.pk, "codename": self.project.codename}
        payload = {
            "event": {
                "op": "UPDATE",
                "data": {
                    "old": dict(row, end_date=str(old_end)),
                    "new": dict(row, end_date=str(new_end)),
                },
            }
        }
        return self.client.post(
            self.uri,
            json.dumps(payload),
            content_type="application/json",
            HTTP_HASURA_ACTION_SECRET=secret,
        )

    def test_event_moves_a_token_that_follows_the_end_date(self):
        token, _ = make_project_rw_token(
            self.user,
            self.project,
            expiry_date=default_project_token_expiry(self.old_end),
        )

        response = self.post_event(self.old_end, self.new_end)

        self.assertEqual(response.status_code, HTTPStatus.OK)
        token.refresh_from_db()
        self.assertEqual(token.expiry_date, default_project_token_expiry(self.new_end))

    def test_hand_set_expiry_and_revoked_tokens_are_left_alone(self):
        hand_set_expiry = end_of_day(self.old_end + timedelta(days=3))
        hand_set, _ = make_project_rw_token(
            self.user, self.project, name="Hand set", expiry_date=hand_set_expiry
        )
        revoked, _ = make_project_rw_token(
            self.user,
            self.project,
            name="Revoked",
            expiry_date=default_project_token_expiry(self.old_end),
        )
        ServiceToken.objects.revoke_token(revoked)

        updated = sync_project_token_expiry(
            self.project.pk, self.old_end, self.new_end
        )

        self.assertEqual(updated, 0)
        hand_set.refresh_from_db()
        revoked.refresh_from_db()
        self.assertEqual(hand_set.expiry_date, hand_set_expiry)
        self.assertEqual(
            revoked.expiry_date, default_project_token_expiry(self.old_end)
        )

    def test_read_only_and_other_project_tokens_are_left_alone(self):
        other_project = future_project()
        ProjectAssignmentFactory(project=other_project, operator=self.user)
        old_expiry = default_project_token_expiry(self.old_end)
        other, _ = make_project_rw_token(
            self.user, other_project, name="Other project", expiry_date=old_expiry
        )

        updated = sync_project_token_expiry(
            self.project.pk, self.old_end, self.new_end
        )

        self.assertEqual(updated, 0)
        other.refresh_from_db()
        self.assertEqual(other.expiry_date, old_expiry)

    def test_unchanged_end_date_changes_nothing(self):
        self.assertEqual(
            sync_project_token_expiry(self.project.pk, self.old_end, self.old_end), 0
        )

    def test_event_requires_the_action_secret(self):
        response = self.post_event(self.old_end, self.new_end, secret="wrong")

        self.assertEqual(response.status_code, HTTPStatus.FORBIDDEN)


class ProjectRwTokenActionTests(TestCase):
    """A project read/write token can upload evidence and set tags in its project only."""

    @classmethod
    def setUpTestData(cls):
        cls.user = UserFactory(password=PASSWORD, role="user", is_active=True)
        cls.project = future_project()
        cls.other_project = future_project()
        ProjectAssignmentFactory(project=cls.project, operator=cls.user)
        ProjectAssignmentFactory(project=cls.other_project, operator=cls.user)
        cls.report = ReportFactory(project=cls.project)
        cls.other_report = ReportFactory(project=cls.other_project)
        cls.finding = ReportFindingLinkFactory(report=cls.report)
        cls.other_finding = ReportFindingLinkFactory(report=cls.other_report)
        cls.rw_token_obj, cls.rw_token = make_project_rw_token(cls.user, cls.project)
        principal = ServicePrincipal.objects.create(
            name="Reader",
            service_type=ServicePrincipal.ServiceType.INTEGRATION,
            created_by=cls.user,
        )
        _, cls.read_token = ServiceToken.objects.create_token(
            name="Reader token",
            created_by=cls.user,
            service_principal=principal,
            permissions=ServiceToken.build_permissions_for_preset(
                ServiceTokenPreset.PROJECT_READ, project_id=cls.project.pk
            ),
        )

    def setUp(self):
        self.client = Client()

    def post_action(self, name, bearer, action_input):
        return self.client.post(
            reverse(name),
            json.dumps({"input": action_input}),
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {bearer}",
            HTTP_HASURA_ACTION_SECRET=ACTION_SECRET,
        )

    def upload(self, bearer, report, friendly_name="proof"):
        return self.post_action(
            "api:graphql_upload_evidence",
            bearer,
            {
                "filename": "proof.txt",
                "file_base64": base64.b64encode(b"proof").decode("ascii"),
                "friendly_name": friendly_name,
                "description": "Uploaded by a service token",
                "caption": "Proof",
                "report": report.pk,
            },
        )

    def test_rw_token_uploads_evidence_to_its_project(self):
        response = self.upload(self.rw_token, self.report)

        self.assertEqual(response.status_code, HTTPStatus.CREATED)
        evidence = self.report.evidence_set.get()
        self.assertEqual(evidence.pk, response.json()["id"])
        self.assertIsNone(evidence.uploaded_by)

    def test_rw_token_cannot_upload_evidence_to_another_project(self):
        response = self.upload(self.rw_token, self.other_report)

        self.assertEqual(response.status_code, HTTPStatus.FORBIDDEN)
        self.assertFalse(self.other_report.evidence_set.exists())

    def test_read_token_cannot_upload_evidence(self):
        response = self.upload(self.read_token, self.report)

        self.assertEqual(response.status_code, HTTPStatus.FORBIDDEN)
        self.assertFalse(self.report.evidence_set.exists())

    def test_upload_to_an_unknown_report_is_rejected(self):
        response = self.post_action(
            "api:graphql_upload_evidence",
            self.rw_token,
            {
                "filename": "proof.txt",
                "file_base64": base64.b64encode(b"proof").decode("ascii"),
                "friendly_name": "proof",
                "caption": "Proof",
                "report": 999999,
            },
        )

        self.assertEqual(response.status_code, HTTPStatus.FORBIDDEN)

    def set_tags(self, bearer, model, obj):
        return self.post_action(
            "api:graphql_set_tags",
            bearer,
            {"model": model, "id": obj.pk, "tags": ["retest", "web"]},
        )

    def test_rw_token_sets_tags_inside_its_project(self):
        for model, obj in (
            ("report_finding_link", self.finding),
            ("report", self.report),
            ("project", self.project),
        ):
            with self.subTest(model=model):
                response = self.set_tags(self.rw_token, model, obj)

                self.assertEqual(response.status_code, HTTPStatus.OK)
                self.assertEqual(set(obj.tags.names()), {"retest", "web"})

    def test_rw_token_cannot_set_tags_in_another_project(self):
        response = self.set_tags(
            self.rw_token, "report_finding_link", self.other_finding
        )

        self.assertEqual(response.status_code, HTTPStatus.NOT_FOUND)
        self.assertEqual(list(self.other_finding.tags.names()), [])

    def test_read_token_cannot_set_tags(self):
        response = self.set_tags(self.read_token, "report_finding_link", self.finding)

        self.assertEqual(response.status_code, HTTPStatus.FORBIDDEN)
        self.assertEqual(list(self.finding.tags.names()), [])

    def test_rw_token_cannot_tag_the_global_finding_library(self):
        response = self.post_action(
            "api:graphql_set_tags",
            self.rw_token,
            {"model": "finding", "id": 1, "tags": ["x"]},
        )

        self.assertEqual(response.status_code, HTTPStatus.FORBIDDEN)


class ProjectRwTokenFormTests(TestCase):
    """The service token form offers the read/write preset for exactly one project."""

    @classmethod
    def setUpTestData(cls):
        cls.user = UserFactory(password="SuperNaturalReporting!")
        cls.project = ProjectFactory()
        cls.second_project = ProjectFactory()
        ProjectAssignmentFactory(project=cls.project, operator=cls.user)
        ProjectAssignmentFactory(project=cls.second_project, operator=cls.user)
        cls.uri = reverse("api:ajax_create_service_token")

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(
            self.client_auth.login(
                username=self.user.username, password="SuperNaturalReporting!"
            )
        )

    def post(self, projects, **extra):
        data = {
            "token_preset": ServiceTokenPreset.PROJECT_RW,
            "name": "Runner",
            "new_service_principal_name": "Engagement runner",
            "projects": projects,
            "expiry_date": (timezone.now() + timedelta(days=1)).strftime(
                "%Y-%m-%dT%H:%M"
            ),
        }
        data.update(extra)
        return self.client_auth.post(self.uri, data=data)

    def test_the_form_offers_the_preset(self):
        response = self.client_auth.get(self.uri)

        self.assertContains(response, 'value="project_rw"')
        self.assertContains(response, "Project Read/Write")

    def test_creates_a_read_write_token_for_one_project(self):
        response = self.post([self.project.id])

        self.assertEqual(response.status_code, HTTPStatus.FOUND)
        token = ServiceToken.objects.get(name="Runner")
        self.assertEqual(token.get_token_preset(), ServiceTokenPreset.PROJECT_RW)
        self.assertEqual(token.get_allowed_project_ids(), [self.project.id])
        self.assertEqual(
            sorted(token.permissions.values_list("action", flat=True)),
            ["create", "read", "update"],
        )

    def test_the_scope_choice_is_ignored(self):
        response = self.post([self.project.id], project_scope="all_accessible")

        self.assertEqual(response.status_code, HTTPStatus.FOUND)
        token = ServiceToken.objects.get(name="Runner")
        self.assertEqual(token.get_allowed_project_ids(), [self.project.id])

    def test_refuses_no_project_or_several(self):
        for projects in ([], [self.project.id, self.second_project.id]):
            with self.subTest(projects=projects):
                response = self.post(projects)

                self.assertEqual(response.status_code, HTTPStatus.OK)
                self.assertContains(response, "Select exactly one project")
        self.assertFalse(ServiceToken.objects.filter(name="Runner").exists())

    def test_refuses_a_project_the_user_cannot_reach(self):
        response = self.post([ProjectFactory().id])

        self.assertEqual(response.status_code, HTTPStatus.OK)
        self.assertFalse(ServiceToken.objects.filter(name="Runner").exists())

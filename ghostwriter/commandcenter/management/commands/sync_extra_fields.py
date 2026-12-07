"""Create Budget Security's extra field configurations if they are not there yet.

The Penny pipeline writes its findings and report facts into Ghostwriter's ``extraFields``
JSONB, and the report templates and the customer portal read them back. A key in that
column is only *rendered* by a document template, and only *editable* in the finding
editor, once an Extra Field Configuration exists for it, so a fresh instance renders
nothing until the configurations are created. Clicking 61 of them into the admin by hand
is the kind of step that gets half-done, so the build does it.

The spec lives in ``extra_fields.json`` beside this file. It is GENERATED from Penny's
``references/ghostwriter-extra-fields.tsv``, which is the one table of every field the
pipeline reads or writes -- add a row there and regenerate, never hand-edit the JSON.

Run by ``compose/production/django/start`` after ``migrate``. It is idempotent and
additive by design:

* a field is matched on its natural key, ``(target_model, internal_name)``, never on a
  primary key, so it does not matter in which order an instance acquired its fields;
* an existing configuration is **left alone**. Display name, description, position and
  default are editable in the admin, and a person's edit there outranks this file. Use
  ``--update`` to push the generated text over them anyway;
* nothing is ever deleted. Removing a row from the spec does not remove the field, and
  so cannot destroy the data stored under it. ``--check`` reports the difference.
* a field whose target model is not seeded yet is skipped with a warning, because a new
  instance starts its container before the seed data is loaded and a failure here would
  keep it from starting at all. The next start creates it. ``--check`` still fails.

``--check`` exits non-zero when something is missing and writes nothing, which is what a
deploy smoke test wants.
"""

# Standard Libraries
import json
import os

# Django Imports
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

# Ghostwriter Libraries
from ghostwriter.commandcenter.models import EXTRA_FIELD_TYPES, ExtraFieldModel, ExtraFieldSpec

SPEC_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "extra_fields.json")

# Only the fields themselves are our business. The models they hang off are seeded by
# ghostwriter/commandcenter/fixtures/initial.json, and a spec naming one that does not
# exist is a mistake in the spec, not something to create on the fly.
REQUIRED_KEYS = ("target_model", "internal_name", "display_name", "type")


def load_spec(path=SPEC_PATH):
    """Read and validate the spec. Raises ``CommandError`` on anything malformed."""
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except FileNotFoundError as err:
        raise CommandError(f"Extra field spec not found: {path}") from err
    except ValueError as err:
        raise CommandError(f"Extra field spec is not valid JSON: {err}") from err

    fields = doc.get("fields") if isinstance(doc, dict) else None
    if not isinstance(fields, list) or not fields:
        raise CommandError(f"Extra field spec has no 'fields' list: {path}")

    seen = set()
    for field in fields:
        if not isinstance(field, dict):
            raise CommandError(f"Extra field spec holds a non-object entry: {field!r}")
        missing = [k for k in REQUIRED_KEYS if not field.get(k)]
        if missing:
            raise CommandError(f"Extra field {field!r} is missing {', '.join(missing)}")
        if field["type"] not in EXTRA_FIELD_TYPES:
            raise CommandError(
                f"Extra field {field['internal_name']!r} has unknown type {field['type']!r}; "
                f"known types are {', '.join(sorted(EXTRA_FIELD_TYPES))}"
            )
        # `user_default_value` is text that the type's `from_str` parses when a new
        # record is created, so a json field defaulting to "" would raise on every new
        # finding. Catch that here rather than in production.
        default = field.get("user_default_value", "")
        if not isinstance(default, str):
            raise CommandError(
                f"Extra field {field['internal_name']!r} has a non-string "
                f"user_default_value {default!r}; it is stored as text"
            )
        try:
            EXTRA_FIELD_TYPES[field["type"]].from_str(default)
        except Exception as err:
            raise CommandError(
                f"Extra field {field['internal_name']!r} has a default {default!r} that "
                f"its type ({field['type']}) cannot parse: {err}"
            ) from err
        key = (field["target_model"], field["internal_name"])
        if key in seen:
            raise CommandError(f"Extra field spec lists {key} twice")
        seen.add(key)
    return fields


class Command(BaseCommand):
    help = "Create the extra field configurations the Penny pipeline and report templates need."

    def add_arguments(self, parser):
        parser.add_argument(
            "--check",
            action="store_true",
            help="Report what is missing and exit non-zero; change nothing.",
        )
        parser.add_argument(
            "--update",
            action="store_true",
            help="Also overwrite the display name, description and default of fields that "
            "already exist. Off by default so an edit made in the admin survives a deploy.",
        )
        parser.add_argument(
            "--spec",
            default=SPEC_PATH,
            help="Path to the spec JSON (default: extra_fields.json beside this command).",
        )

    def handle(self, *args, **options):
        fields = load_spec(options["spec"])

        known_models = set(ExtraFieldModel.objects.values_list("pk", flat=True))
        unknown = sorted({f["target_model"] for f in fields} - known_models)
        if unknown:
            message = (
                "The spec names extra field models that do not exist: "
                f"{', '.join(unknown)}. Seed them first "
                "(ghostwriter/commandcenter/fixtures/initial.json)."
            )
            if options["check"]:
                raise CommandError(message)
            # On a new instance the container starts before the seed data is loaded,
            # and a failure here would stop it from ever starting. Skip those fields;
            # the next start, after seeding, creates them.
            self.stderr.write(self.style.WARNING(f"{message} Skipping their fields."))
            fields = [f for f in fields if f["target_model"] in known_models]

        existing = {
            (spec.target_model_id, spec.internal_name): spec
            for spec in ExtraFieldSpec.objects.all()
        }
        missing = [f for f in fields if (f["target_model"], f["internal_name"]) not in existing]

        if options["check"]:
            for field in missing:
                self.stdout.write(
                    f"MISSING {field['target_model']}.{field['internal_name']} ({field['type']})"
                )
            self.stdout.write(
                f"{len(fields) - len(missing)} of {len(fields)} extra fields are configured."
            )
            if missing:
                raise CommandError(f"{len(missing)} extra field(s) are not configured.")
            return

        created = 0
        updated = 0
        # One transaction: ExtraFieldSpec.save() renumbers its siblings, so a failure
        # part way through would otherwise leave the positions half-shuffled.
        with transaction.atomic():
            for field in fields:
                key = (field["target_model"], field["internal_name"])
                spec = existing.get(key)
                if spec is None:
                    ExtraFieldSpec.objects.create(
                        target_model_id=field["target_model"],
                        internal_name=field["internal_name"],
                        display_name=field["display_name"],
                        description=field.get("description", ""),
                        type=field["type"],
                        user_default_value=field.get("user_default_value", ""),
                        # left to the model, which appends it after the existing fields
                        position=None,
                    )
                    created += 1
                    continue

                if not options["update"]:
                    continue
                wanted = {
                    "display_name": field["display_name"],
                    "description": field.get("description", ""),
                    "type": field["type"],
                    "user_default_value": field.get("user_default_value", ""),
                }
                if all(getattr(spec, k) == v for k, v in wanted.items()):
                    continue
                for k, v in wanted.items():
                    setattr(spec, k, v)
                spec.save()
                updated += 1

        self.stdout.write(
            self.style.SUCCESS(
                f"Extra fields: {created} created, {updated} updated, "
                f"{len(fields) - created - updated} already configured."
            )
        )

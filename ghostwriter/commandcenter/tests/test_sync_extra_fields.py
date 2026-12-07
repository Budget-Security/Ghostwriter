# Standard Libraries
import json
import logging
import os
import tempfile
from io import StringIO

# Django Imports
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase

# Ghostwriter Libraries
from ghostwriter.commandcenter.management.commands.sync_extra_fields import SPEC_PATH, load_spec
from ghostwriter.commandcenter.models import EXTRA_FIELD_TYPES, ExtraFieldModel, ExtraFieldSpec
from ghostwriter.factories import ExtraFieldModelFactory, ExtraFieldSpecFactory

logging.disable(logging.CRITICAL)


def write_spec(fields):
    handle, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(handle, "w", encoding="utf-8") as fh:
        json.dump({"fields": fields}, fh)
    return path


class SyncExtraFieldsSpecTests(TestCase):
    """The shipped spec file itself must be loadable and internally consistent."""

    def test_shipped_spec_is_valid(self):
        fields = load_spec(SPEC_PATH)
        self.assertGreater(len(fields), 0)

    def test_shipped_spec_defaults_parse(self):
        """A `user_default_value` is text the type parses for every new record.

        `json.loads("")` raises, so a json field left with an empty default would break
        the creation of every finding or report. Guard the whole file.
        """
        for field in load_spec(SPEC_PATH):
            spec = EXTRA_FIELD_TYPES[field["type"]]
            spec.from_str(field.get("user_default_value", ""))

    def test_shipped_spec_targets_seeded_models(self):
        """Every target model must be one the initial fixture seeds."""
        seeded = {
            "reporting.Finding", "reporting.Report", "reporting.Observation",
            "rolodex.Project", "rolodex.Client", "oplog.OplogEntry",
            "shepherd.Domain", "shepherd.StaticServer",
        }
        for field in load_spec(SPEC_PATH):
            self.assertIn(field["target_model"], seeded)

    def test_rejects_unknown_type(self):
        path = write_spec([{"target_model": "reporting.Finding", "internal_name": "x",
                            "display_name": "X", "type": "nope"}])
        with self.assertRaisesRegex(CommandError, "unknown type"):
            load_spec(path)

    def test_rejects_unparseable_default(self):
        path = write_spec([{"target_model": "reporting.Finding", "internal_name": "x",
                            "display_name": "X", "type": "json",
                            "user_default_value": ""}])
        with self.assertRaisesRegex(CommandError, "cannot parse"):
            load_spec(path)

    def test_rejects_duplicate_field(self):
        field = {"target_model": "reporting.Finding", "internal_name": "x",
                 "display_name": "X", "type": "single_line_text"}
        with self.assertRaisesRegex(CommandError, "twice"):
            load_spec(write_spec([field, dict(field)]))

    def test_rejects_missing_file(self):
        with self.assertRaisesRegex(CommandError, "not found"):
            load_spec("/nonexistent/extra_fields.json")


class SyncExtraFieldsCommandTests(TestCase):
    """Collection of tests for the ``sync_extra_fields`` management command."""

    @classmethod
    def setUpTestData(cls):
        cls.model = ExtraFieldModelFactory(
            model_internal_name="reporting.Finding", model_display_name="Findings"
        )
        cls.spec_path = write_spec([
            {"target_model": "reporting.Finding", "internal_name": "confidence",
             "display_name": "Confidence", "description": "How sure we are.",
             "type": "single_line_text", "user_default_value": ""},
            {"target_model": "reporting.Finding", "internal_name": "occurrences",
             "display_name": "Occurrences", "description": "Affected operations.",
             "type": "json", "user_default_value": "[]"},
        ])

    def run_command(self, *args):
        out = StringIO()
        call_command("sync_extra_fields", "--spec", self.spec_path, *args, stdout=out)
        return out.getvalue()

    def test_creates_missing_fields(self):
        self.assertEqual(ExtraFieldSpec.objects.count(), 0)
        output = self.run_command()
        self.assertIn("2 created", output)
        self.assertEqual(ExtraFieldSpec.objects.count(), 2)
        spec = ExtraFieldSpec.objects.get(internal_name="occurrences")
        self.assertEqual(spec.type, "json")
        self.assertEqual(spec.initial_value(), [])
        self.assertEqual(spec.display_name, "Occurrences")

    def test_is_idempotent(self):
        self.run_command()
        output = self.run_command()
        self.assertIn("0 created", output)
        self.assertIn("2 already configured", output)
        self.assertEqual(ExtraFieldSpec.objects.count(), 2)

    def test_matches_on_natural_key_not_pk(self):
        """A field configured by hand is adopted, whatever primary key it got."""
        ExtraFieldSpecFactory(
            target_model=self.model, internal_name="confidence",
            display_name="Set By Hand", type="single_line_text", user_default_value="",
        )
        output = self.run_command()
        self.assertIn("1 created", output)
        self.assertEqual(ExtraFieldSpec.objects.filter(internal_name="confidence").count(), 1)

    def test_leaves_an_edited_field_alone(self):
        self.run_command()
        spec = ExtraFieldSpec.objects.get(internal_name="confidence")
        spec.display_name = "Renamed In The Admin"
        spec.save()
        self.run_command()
        spec.refresh_from_db()
        self.assertEqual(spec.display_name, "Renamed In The Admin")

    def test_update_flag_overwrites(self):
        self.run_command()
        spec = ExtraFieldSpec.objects.get(internal_name="confidence")
        spec.display_name = "Renamed In The Admin"
        spec.save()
        output = self.run_command("--update")
        spec.refresh_from_db()
        self.assertEqual(spec.display_name, "Confidence")
        self.assertIn("1 updated", output)

    def test_never_deletes(self):
        other = ExtraFieldSpecFactory(
            target_model=self.model, internal_name="not_in_the_spec",
            type="single_line_text", user_default_value="",
        )
        self.run_command()
        self.assertTrue(ExtraFieldSpec.objects.filter(pk=other.pk).exists())

    def test_check_reports_missing_and_fails(self):
        with self.assertRaises(CommandError):
            self.run_command("--check")
        self.assertEqual(ExtraFieldSpec.objects.count(), 0)

    def test_check_passes_once_configured(self):
        self.run_command()
        output = self.run_command("--check")
        self.assertIn("2 of 2", output)

    def unseeded_spec(self):
        return write_spec([
            {"target_model": "nope.Missing", "internal_name": "x",
             "display_name": "X", "type": "single_line_text"},
            {"target_model": "reporting.Finding", "internal_name": "confidence",
             "display_name": "Confidence", "type": "single_line_text"},
        ])

    def test_skips_an_unseeded_target_model_without_failing(self):
        """A new instance starts before its seed data is loaded; start must not fail."""
        err = StringIO()
        call_command("sync_extra_fields", "--spec", self.unseeded_spec(),
                     stdout=StringIO(), stderr=err)
        self.assertIn("do not exist", err.getvalue())
        self.assertIn("nope.Missing", err.getvalue())
        self.assertEqual(
            list(ExtraFieldSpec.objects.values_list("target_model_id", "internal_name")),
            [("reporting.Finding", "confidence")],
        )

    def test_check_fails_on_unseeded_target_model(self):
        with self.assertRaisesRegex(CommandError, "do not exist"):
            call_command("sync_extra_fields", "--spec", self.unseeded_spec(), "--check",
                         stdout=StringIO(), stderr=StringIO())
        self.assertFalse(ExtraFieldSpec.objects.exists())

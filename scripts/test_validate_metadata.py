"""Regression tests for archived/pending publication guard semantics."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("validate_metadata", Path(__file__).with_name("validate-metadata.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class PublicationGuardTests(unittest.TestCase):
    def setUp(self):
        self.data = {
            "metadata": {"title": "Example", "description": "Example", "creators": [{"name": "Example"}],
                         "keywords": ["example"], "version": "v1.0"},
            "candidate_only": False,
            "do_not_publish_until_author_approval": False,
            "author_publish_approved_at_utc": "2026-12-13T07:00:14Z",
        }
        self.versions = {"archive_published": {"version": "v1.0", "doi": "10.5281/zenodo.123"}}
        self.registry = {"published_current_archive": "10.5281/zenodo.123", "concept": "10.5281/zenodo.456"}

    def errors(self):
        return module.validate(self.data, self.versions, self.registry)

    def test_approved_snapshot(self):
        self.assertEqual(self.errors(), [])

    def test_pending_candidate(self):
        self.data.update(candidate_only=True, do_not_publish_until_author_approval=True)
        del self.data["author_publish_approved_at_utc"]
        self.assertEqual(self.errors(), [])

    def test_pending_candidate_missing_guard(self):
        self.data.update(candidate_only=True)
        del self.data["author_publish_approved_at_utc"]
        self.assertTrue(self.errors())

    def test_missing_approval(self):
        del self.data["author_publish_approved_at_utc"]
        self.assertTrue(self.errors())

    def test_invalid_timestamp(self):
        self.data["author_publish_approved_at_utc"] = "not-a-timestamp"
        self.assertTrue(self.errors())

    def test_conflicting_candidate_approval(self):
        self.data.update(candidate_only=True, do_not_publish_until_author_approval=True)
        self.assertTrue(self.errors())

    def test_mismatched_version(self):
        self.versions["archive_published"]["version"] = "v2.0"
        self.assertTrue(self.errors())

    def test_mismatched_doi(self):
        self.registry["published_current_archive"] = "10.5281/zenodo.999"
        self.assertTrue(self.errors())

    def test_concept_doi_not_version(self):
        self.registry["concept"] = self.registry["published_current_archive"]
        self.assertTrue(self.errors())

    def test_required_fields(self):
        del self.data["metadata"]["creators"]
        self.assertTrue(self.errors())

    def test_nonboolean_candidate_flag(self):
        self.data["candidate_only"] = "false"
        self.assertTrue(self.errors())


if __name__ == "__main__":
    unittest.main(verbosity=2)

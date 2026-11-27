import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.application_access import (
    authenticate_application,
    create_application,
    delete_application,
    list_applications,
    rotate_application_token,
    update_application_scopes,
)


class ApplicationAccessTest(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.storage_path = Path(self.temp_dir.name)
        self.registry_file = self.storage_path / "applications.json"
        self.patches = [
            patch("app.application_access.STORAGE_DIR", self.storage_path),
            patch("app.application_access.APPLICATION_FILE", self.registry_file),
            patch("app.application_access.initialize_storage"),
        ]
        for patcher in self.patches:
            patcher.start()

    def tearDown(self):
        for patcher in self.patches:
            patcher.stop()
        self.temp_dir.cleanup()

    def test_tokens_are_hashed_and_scopes_are_returned(self):
        token, application = create_application("billing-api", ["payments-db"])

        stored_registry = self.registry_file.read_text(encoding="utf-8")
        self.assertNotIn(token, stored_registry)
        self.assertNotIn("token_hash", json.dumps(list_applications()))
        self.assertEqual(application["read_secrets"], ["payments-db"])
        self.assertEqual(
            authenticate_application(token),
            {"name": "billing-api", "read_secrets": ["payments-db"]},
        )
        self.assertIsNone(authenticate_application("not-a-valid-token"))

    def test_rotating_token_invalidates_the_previous_token(self):
        token, _ = create_application("billing-api", [])

        replacement = rotate_application_token("billing-api")

        self.assertIsNone(authenticate_application(token))
        self.assertEqual(
            authenticate_application(replacement)["name"],
            "billing-api",
        )

    def test_scope_updates_and_revocation_take_effect(self):
        token, _ = create_application("billing-api", ["payments-db"])
        update_application_scopes("billing-api", ["payments-api"])

        self.assertEqual(
            authenticate_application(token)["read_secrets"],
            ["payments-api"],
        )
        delete_application("billing-api")
        self.assertIsNone(authenticate_application(token))
        self.assertEqual(list_applications(), [])

    def test_duplicate_and_invalid_scopes_are_rejected(self):
        with self.assertRaises(ValueError):
            create_application("billing-api", ["payments-db", "payments-db"])
        create_application("billing-api", [])
        with self.assertRaises(FileExistsError):
            create_application("billing-api", [])

    def test_scope_count_limit(self):
        scopes = [f"secret-{index}" for index in range(100)]
        create_application("wide-reader", scopes)
        with self.assertRaisesRegex(ValueError, "at most 100"):
            create_application("too-wide-reader", scopes + ["secret-extra"])


if __name__ == "__main__":
    unittest.main()

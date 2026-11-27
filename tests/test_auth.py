import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException

from app.auth import bootstrap_token


class AuthTest(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.auth_file = Path(self.temp_dir.name) / "auth_token.dpapi"
        self.initialize_storage_patcher = patch("app.auth.initialize_storage")
        self.initialize_storage = self.initialize_storage_patcher.start()
        self.patches = [
            patch("app.auth.AUTH_FILE", self.auth_file),
            self.initialize_storage_patcher,
            patch("app.auth.protect_key", return_value="protected-token"),
        ]
        for patcher in self.patches:
            if patcher is not self.initialize_storage_patcher:
                patcher.start()

    def tearDown(self):
        for patcher in self.patches:
            patcher.stop()
        self.temp_dir.cleanup()

    def test_bootstrap_secures_storage_and_persists_only_protected_token(self):
        token = bootstrap_token()

        self.initialize_storage.assert_called_once_with()
        self.assertEqual(len(token), 64)
        self.assertEqual(
            self.auth_file.read_text(encoding="utf-8"),
            "protected-token",
        )

    def test_bootstrap_cannot_replace_existing_admin_token(self):
        self.auth_file.write_text("existing-token", encoding="utf-8")

        with self.assertRaises(HTTPException) as error:
            bootstrap_token()

        self.assertEqual(error.exception.status_code, 409)


if __name__ == "__main__":
    unittest.main()

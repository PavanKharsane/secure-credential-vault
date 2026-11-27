import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.credential_store import (
    load_credentials,
    save_credentials,
    store_credential,
)


class CredentialStoreValidationTest(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.storage_path = Path(self.temp_dir.name)

        self.credentials_file = self.storage_path / "credentials.json"

        self.storage_patch = patch(
            "app.credential_store.STORAGE_DIR",
            self.storage_path
        )

        self.file_patch = patch(
            "app.credential_store.CREDENTIAL_FILE",
            self.credentials_file
        )
        self.initialize_patch = patch("app.credential_store.initialize_storage")

        self.storage_patch.start()
        self.file_patch.start()
        self.initialize_patch.start()

    def tearDown(self):
        self.initialize_patch.stop()
        self.storage_patch.stop()
        self.file_patch.stop()
        self.temp_dir.cleanup()

    def test_empty_credential_name_rejected(self):
        with self.assertRaises(ValueError):
            store_credential("", "username", "password")

    def test_empty_username_rejected(self):
        with self.assertRaises(ValueError):
            store_credential("database", "", "password")

    def test_empty_password_rejected(self):
        with self.assertRaises(ValueError):
            store_credential("database", "username", "")

    def test_invalid_json_rejected(self):
        self.credentials_file.write_text(
            "{invalid json",
            encoding="utf-8"
        )

        with self.assertRaises(ValueError):
            load_credentials()

    def test_json_array_rejected(self):
        self.credentials_file.write_text(
            json.dumps(["invalid", "credential data"]),
            encoding="utf-8"
        )

        with self.assertRaises(ValueError):
            load_credentials()

    def test_save_and_load_credentials(self):
        expected = {
            "database": {
                "username": "finops_app",
                "encrypted_password": "sample-encrypted-data"
            }
        }

        save_credentials(expected)

        actual = load_credentials()

        self.assertEqual(actual, expected)

    def test_atomic_save_does_not_leave_temp_file(self):
        credentials = {
            "database": {
                "username": "finops_app",
                "encrypted_password": "sample-encrypted-data"
            }
        }

        save_credentials(credentials)

        temp_files = list(self.storage_path.glob("*.tmp"))

        self.assertEqual(temp_files, [])


if __name__ == "__main__":
    unittest.main()
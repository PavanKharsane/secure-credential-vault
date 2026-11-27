
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from app.credential_store import (
    load_credentials,
    store_credential,
    retrieve_credential,
    initialize_storage as initialize_storage_actual,
)


class CredentialStoreTest(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.storage_path = Path(self.temp_dir.name)

        self.credentials_file = self.storage_path / "credentials.json"
        self.key_file = self.storage_path / "encryption_key.dpapi"

        patchers = [
            patch("app.credential_store.STORAGE_DIR", self.storage_path),
            patch("app.credential_store.CREDENTIAL_FILE", self.credentials_file),
            patch("app.credential_store.KEY_FILE", self.key_file),
            patch("app.credential_store.initialize_storage"),
        ]

        self.patchers = patchers

        for patcher in self.patchers:
            patcher.start()

    def tearDown(self):
        for patcher in self.patchers:
            patcher.stop()

        self.temp_dir.cleanup()

    def test_storage_files_are_created(self):
        with (
            patch("app.credential_store._SECURED_STORAGE_PATHS", set()),
            patch(
                "app.credential_store.subprocess.run",
                return_value=SimpleNamespace(returncode=0),
            ) as mock_run,
        ):
            initialize_storage_actual()

        self.assertTrue(self.storage_path.exists())
        self.assertTrue(self.storage_path.is_dir())
        if os.name == "nt":
            self.assertEqual(mock_run.call_count, 3)

    @unittest.skipUnless(os.name == "nt", "Windows ACL behavior")
    def test_storage_acl_failure_is_not_silently_ignored(self):
        with (
            patch("app.credential_store._SECURED_STORAGE_PATHS", set()),
            patch("app.credential_store.subprocess.run", return_value=SimpleNamespace(returncode=1)),
            patch.dict(os.environ, {"USERNAME": "test-user"}),
        ):
            with self.assertRaisesRegex(RuntimeError, "permissions could not be restricted"):
                initialize_storage_actual()

    @patch("app.credential_store.encrypt_data")
    @patch("app.credential_store.generate_encryption_key")
    @patch("app.credential_store.protect_key")
    def test_store_and_retrieve_credential(
        self,
        mock_protect_key,
        mock_generate_key,
        mock_encrypt
    ):
        mock_generate_key.return_value = b"A" * 32
        mock_protect_key.return_value = "protected-key"
        mock_encrypt.return_value = "encrypted-password"

        store_credential(
            "database",
            "finops_app",
            "test-password"
        )

        mock_encrypt.assert_called_once_with(
            b"A" * 32,
            "test-password"
        )

        credentials = load_credentials()

        self.assertEqual(
            credentials["database"]["username"],
            "finops_app"
        )

        self.assertEqual(
            credentials["database"]["encrypted_password"],
            "encrypted-password"
        )

    @patch("app.credential_store.encrypt_data")
    @patch("app.credential_store.generate_encryption_key")
    @patch("app.credential_store.protect_key")
    def test_password_is_not_stored_as_plaintext(
        self,
        mock_protect_key,
        mock_generate_key,
        mock_encrypt
    ):
        mock_generate_key.return_value = b"A" * 32
        mock_protect_key.return_value = "protected-key"
        mock_encrypt.return_value = "encrypted-password"

        store_credential(
            "database",
            "finops_app",
            "SuperSecret123"
        )

        file_content = self.credentials_file.read_text(
            encoding="utf-8"
        )

        self.assertNotIn("SuperSecret123", file_content)
        self.assertIn("encrypted-password", file_content)

    @patch("app.credential_store.decrypt_data")
    @patch("app.credential_store.unprotect_key")
    def test_credentials_file_contains_encrypted_data(
        self,
        mock_unprotect_key,
        mock_decrypt
    ):
        self.credentials_file.write_text(
            json.dumps({
                "database": {
                    "username": "finops_app",
                    "encrypted_password": "encrypted-password"
                }
            }),
            encoding="utf-8"
        )

        self.key_file.write_text(
            "protected-key",
            encoding="utf-8"
        )

        mock_unprotect_key.return_value = b"A" * 32
        mock_decrypt.return_value = "actual-password"

        credential = retrieve_credential("database")

        self.assertEqual(
            credential["password"],
            "actual-password"
        )

        mock_decrypt.assert_called_once_with(
            b"A" * 32,
            "encrypted-password"
        )

    def test_missing_credential_raises_error(self):
        with self.assertRaises(KeyError):
            retrieve_credential("missing_database")

    @patch("app.credential_store.unprotect_key")
    @patch("app.credential_store.encrypt_data")
    @patch("app.credential_store.generate_encryption_key")
    @patch("app.credential_store.protect_key")
    def test_multiple_credentials(
        self,
        mock_protect_key,
        mock_generate_key,
        mock_encrypt,
        mock_unprotect_key
    ):
        mock_generate_key.return_value = b"A" * 32
        mock_protect_key.return_value = "protected-key"
        mock_unprotect_key.return_value = b"A" * 32

        mock_encrypt.side_effect = [
            "encrypted-password-1",
            "encrypted-password-2"
        ]

        store_credential(
            "database1",
            "user1",
            "password1"
        )

        store_credential(
            "database2",
            "user2",
            "password2"
        )

        credentials = load_credentials()

        self.assertEqual(len(credentials), 2)
        self.assertIn("database1", credentials)
        self.assertIn("database2", credentials)


if __name__ == "__main__":
    unittest.main()

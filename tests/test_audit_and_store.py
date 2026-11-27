import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.audit_logger import log_credential_access, logger, read_audit_events
from app.credential_store import delete_credential, list_credentials, store_credential


class AuditAndStoreTest(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.storage = Path(self.temp_dir.name)
        self.patches = [
            patch("app.credential_store.STORAGE_DIR", self.storage),
            patch("app.credential_store.CREDENTIAL_FILE", self.storage / "credentials.json"),
            patch("app.credential_store.KEY_FILE", self.storage / "encryption_key.dpapi"),
            patch("app.credential_store.initialize_storage"),
        ]
        for patcher in self.patches:
            patcher.start()

    def tearDown(self):
        for patcher in reversed(self.patches):
            patcher.stop()
        self.temp_dir.cleanup()

    @patch("app.credential_store.encrypt_data", return_value="encrypted-data")
    @patch("app.credential_store.generate_encryption_key", return_value=b"A" * 32)
    @patch("app.credential_store.protect_key", return_value="protected-key")
    def test_list_delete_and_store(
        self,
        mock_protect,
        mock_generate,
        mock_encrypt,
    ):
        store_credential("database", "finops_app", "SuperSecret123!")
        credentials = list_credentials()
        self.assertEqual(credentials, [{"name": "database", "username": "finops_app"}])
        serialized = json.dumps(credentials)
        self.assertNotIn("SuperSecret123!", serialized)
        delete_credential("database")
        self.assertEqual(list_credentials(), [])

    def test_audit_event_contains_no_password_and_is_readable(self):
        log_credential_access(
            "database",
            "success",
            requester="local-admin",
            operation="credential_retrieve",
        )
        events = read_audit_events(10)
        self.assertTrue(events)
        serialized = json.dumps(events)
        self.assertNotIn("password=", serialized)
        self.assertIn("credential_retrieve", serialized)

    def test_audit_fields_are_sanitized_and_failure_status_is_normalized(self):
        with patch.object(logger, "info") as mock_info:
            log_credential_access(
                "../db\n",
                "unexpected",
                requester="remote\nuser",
                operation="x" * 80,
            )

        event = json.loads(mock_info.call_args.args[0])
        self.assertEqual(event["credential"], ".._db_")
        self.assertEqual(event["requester"], "remote_user")
        self.assertEqual(event["status"], "failure")
        self.assertEqual(event["operation"], "x" * 64)

    def test_audit_reader_skips_malformed_and_non_object_lines(self):
        audit_file = self.storage / "audit.jsonl"
        audit_file.write_text(
            '{"event":"old"}\nnot-json\n[]\n{"event":"new"}\n',
            encoding="utf-8",
        )

        with patch("app.audit_logger.AUDIT_LOG_FILE", audit_file):
            events = read_audit_events(10)

        self.assertEqual(events, [{"event": "new"}, {"event": "old"}])

    def test_invalid_name_is_rejected(self):
        with self.assertRaises(ValueError):
            store_credential("../secret", "finops_app", "password")


if __name__ == "__main__":
    unittest.main()

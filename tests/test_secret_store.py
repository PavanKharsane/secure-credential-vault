import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.secret_store import (
    MAX_SECRET_BYTES,
    MAX_SECRET_FIELDS,
    create_secret,
    delete_secret,
    list_secrets,
    retrieve_secret,
    update_secret,
)


class SecretStoreTest(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.storage_path = Path(self.temp_dir.name)
        self.secret_file = self.storage_path / "secrets.json"
        self.patches = [
            patch("app.secret_store.STORAGE_DIR", self.storage_path),
            patch("app.secret_store.SECRET_FILE", self.secret_file),
            patch("app.secret_store.initialize_storage"),
            patch("app.secret_store.load_encryption_key", return_value=b"A" * 32),
        ]
        for patcher in self.patches:
            patcher.start()

    def tearDown(self):
        for patcher in self.patches:
            patcher.stop()
        self.temp_dir.cleanup()

    def test_secret_values_are_encrypted_and_retrievable(self):
        values = {
            "api_key": "do-not-store-in-plaintext",
            "endpoint": "https://service.example",
        }
        create_secret("payments-api", "api_key", values)

        stored_text = self.secret_file.read_text(encoding="utf-8")
        self.assertNotIn("do-not-store-in-plaintext", stored_text)
        self.assertNotIn("https://service.example", stored_text)
        self.assertEqual(
            retrieve_secret("payments-api"),
            {"name": "payments-api", "secret_type": "api_key", "values": values},
        )
        self.assertEqual(
            list_secrets(),
            [{"name": "payments-api", "secret_type": "api_key"}],
        )

    def test_certificate_pem_is_encrypted_as_a_supported_secret(self):
        certificate = "-----BEGIN PRIVATE KEY-----\nprivate-material\n-----END PRIVATE KEY-----"
        create_secret(
            "service-certificate",
            "certificate",
            {"private_key": certificate},
        )

        self.assertNotIn(certificate, self.secret_file.read_text(encoding="utf-8"))
        self.assertEqual(
            retrieve_secret("service-certificate")["values"]["private_key"],
            certificate,
        )

    def test_invalid_secret_data_is_rejected(self):
        with self.assertRaises(ValueError):
            create_secret("payments-api", "unsupported", {"token": "value"})
        with self.assertRaises(ValueError):
            create_secret("payments-api", "service", {})
        with self.assertRaises(ValueError):
            create_secret("payments-api", "service", {"token": ""})

    def test_secret_type_metadata_is_authenticated(self):
        create_secret("payments-api", "api_key", {"token": "private-value"})
        stored = json.loads(self.secret_file.read_text(encoding="utf-8"))
        stored["payments-api"]["secret_type"] = "service"
        self.secret_file.write_text(json.dumps(stored), encoding="utf-8")

        with self.assertRaisesRegex(ValueError, "could not be decrypted"):
            retrieve_secret("payments-api")

    def test_delete_removes_secret(self):
        create_secret("payments-api", "service", {"token": "value"})

        delete_secret("payments-api")

        self.assertEqual(json.loads(self.secret_file.read_text(encoding="utf-8")), {})
        with self.assertRaises(KeyError):
            retrieve_secret("payments-api")

    def test_create_and_update_have_distinct_missing_or_existing_semantics(self):
        create_secret("payments-api", "api_key", {"token": "old-value"})
        with self.assertRaises(FileExistsError):
            create_secret("payments-api", "api_key", {"token": "replacement"})
        with self.assertRaises(KeyError):
            update_secret("missing-api", "api_key", {"token": "value"})

        update_secret("payments-api", "api_key", {"token": "new-value"})

        self.assertEqual(
            retrieve_secret("payments-api")["values"],
            {"token": "new-value"},
        )

    def test_secret_size_limit_accepts_boundary_and_rejects_overflow(self):
        fixed_json = len('{"token":""}'.encode("utf-8"))
        create_secret(
            "maximum-size",
            "service",
            {"token": "x" * (MAX_SECRET_BYTES - fixed_json)},
        )

        with self.assertRaisesRegex(ValueError, "1 MiB size limit"):
            create_secret(
                "oversized",
                "service",
                {"token": "x" * (MAX_SECRET_BYTES - fixed_json + 1)},
            )

    def test_secret_field_count_limit(self):
        create_secret(
            "maximum-fields",
            "service",
            {f"key-{index}": "value" for index in range(MAX_SECRET_FIELDS)},
        )

        with self.assertRaisesRegex(ValueError, "at most 64 fields"):
            create_secret(
                "too-many-fields",
                "service",
                {f"key-{index}": "value" for index in range(MAX_SECRET_FIELDS + 1)},
            )


if __name__ == "__main__":
    unittest.main()

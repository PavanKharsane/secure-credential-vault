import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

import app.api as api
from app.api import app
from app.auth import require_application_access, require_local_admin


class ApiTest(unittest.TestCase):

    def setUp(self):
        api._rate_state.clear()
        self.client = TestClient(app, client=("127.0.0.1", 8000))

    def tearDown(self):
        app.dependency_overrides.clear()
        api._rate_state.clear()

    def test_health_is_public_and_local(self):
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "ok")
        self.assertFalse(response.json()["database_required"])

    def test_startup_secures_storage_before_serving_requests(self):
        with patch("app.api.initialize_storage") as mock_initialize:
            with TestClient(app, client=("127.0.0.1", 8000)):
                mock_initialize.assert_called_once_with()

    def test_non_loopback_clients_are_rejected(self):
        remote_client = TestClient(app, client=("203.0.113.10", 8000))

        response = remote_client.get("/health")

        self.assertEqual(response.status_code, 403)

    def test_write_rate_limit_returns_429(self):
        client = TestClient(
            app,
            client=("127.0.0.1", 8000),
            raise_server_exceptions=False,
        )
        with (
            patch("app.api.log_credential_access"),
            patch("app.auth.log_credential_access"),
        ):
            for _ in range(20):
                client.post(
                    "/credentials",
                    json={"name": "test", "username": "test"},
                )
            response = client.post(
                "/credentials",
                json={"name": "test", "username": "test"},
            )

        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.json()["detail"], "Too many requests.")

    def test_interface_exposes_sensitive_output_controls(self):
        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertIn('id="forget-token"', response.text)
        self.assertIn('id="clear-output"', response.text)
        self.assertIn("Retrieved passwords clear from this view after 30 seconds.", response.text)

    @patch("app.api.retrieve_secret")
    def test_application_can_read_only_a_secret_in_its_scope(self, mock_retrieve):
        app.dependency_overrides[require_application_access] = lambda: {
            "name": "billing-api",
            "read_secrets": ["payments-api"],
        }
        mock_retrieve.return_value = {
            "name": "payments-api",
            "secret_type": "api_key",
            "values": {"api_key": "secret-value"},
        }

        allowed = self.client.get("/v1/secrets/payments-api")
        denied = self.client.get("/v1/secrets/other-api")

        self.assertEqual(allowed.status_code, 200)
        self.assertEqual(allowed.json()["values"]["api_key"], "secret-value")
        self.assertEqual(denied.status_code, 403)
        mock_retrieve.assert_called_once_with("payments-api")

    @patch("app.api.list_secrets")
    def test_application_secret_listing_is_limited_to_its_scope(self, mock_list):
        app.dependency_overrides[require_application_access] = lambda: {
            "name": "billing-api",
            "read_secrets": ["payments-api"],
        }
        mock_list.return_value = [
            {"name": "payments-api", "secret_type": "api_key"},
            {"name": "admin-db", "secret_type": "database"},
        ]

        response = self.client.get("/v1/secrets")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json()["secrets"],
            [{"name": "payments-api", "secret_type": "api_key"}],
        )

    @patch("app.auth.authenticate_application", return_value=None)
    def test_invalid_application_token_is_rejected(self, mock_authenticate):
        response = self.client.get(
            "/v1/secrets",
            headers={"Authorization": "Bearer invalid-token"},
        )

        self.assertEqual(response.status_code, 401)
        mock_authenticate.assert_called_once_with("invalid-token")

    @patch("app.api.create_application", return_value=(
        "one-time-token",
        {"name": "billing-service", "read_secrets": ["payments-api"]},
    ))
    @patch("app.api.list_secrets", return_value=[
        {"name": "payments-api", "secret_type": "api_key"},
    ])
    def test_admin_creates_scoped_application_with_one_time_token(
        self,
        mock_list,
        mock_create,
    ):
        app.dependency_overrides[require_local_admin] = lambda: "local-admin"

        response = self.client.post(
            "/vault/apps",
            json={"name": "billing-service", "read_secrets": ["payments-api"]},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["token"], "one-time-token")
        self.assertEqual(
            response.json()["read_secrets"],
            ["payments-api"],
        )
        mock_create.assert_called_once_with("billing-service", ["payments-api"])
        mock_list.assert_called_once()

    def test_generic_secret_to_scoped_application_flow(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            storage = Path(temp_dir)
            with (
                patch("app.secret_store.STORAGE_DIR", storage),
                patch("app.secret_store.SECRET_FILE", storage / "secrets.json"),
                patch("app.secret_store.initialize_storage"),
                patch("app.secret_store.load_encryption_key", return_value=b"A" * 32),
                patch("app.application_access.STORAGE_DIR", storage),
                patch("app.application_access.APPLICATION_FILE", storage / "applications.json"),
                patch("app.application_access.initialize_storage"),
            ):
                app.dependency_overrides[require_local_admin] = lambda: "local-admin"
                secret_response = self.client.post(
                    "/vault/secrets",
                    json={
                        "name": "payments-api",
                        "secret_type": "api_key",
                        "values": {"api_key": "test-key-not-plaintext-at-rest"},
                    },
                )
                app_response = self.client.post(
                    "/vault/apps",
                    json={
                        "name": "billing-service",
                        "read_secrets": ["payments-api"],
                    },
                )
                token = app_response.json()["token"]
                app.dependency_overrides.clear()

                retrieved = self.client.get(
                    "/v1/secrets/payments-api",
                    headers={"Authorization": f"Bearer {token}"},
                )

                self.assertEqual(secret_response.status_code, 200)
                self.assertEqual(app_response.status_code, 200)
                self.assertEqual(retrieved.status_code, 200)
                self.assertEqual(
                    retrieved.json()["values"]["api_key"],
                    "test-key-not-plaintext-at-rest",
                )
                self.assertNotIn(
                    "test-key-not-plaintext-at-rest",
                    (storage / "secrets.json").read_text(encoding="utf-8"),
                )
                self.assertNotIn(
                    token,
                    (storage / "applications.json").read_text(encoding="utf-8"),
                )

    @patch("app.api.create_secret")
    def test_secret_admin_create_does_not_echo_secret_values(self, mock_store):
        app.dependency_overrides[require_local_admin] = lambda: "local-admin"

        response = self.client.post(
            "/vault/secrets",
            json={
                "name": "payments-api",
                "secret_type": "api_key",
                "values": {"api_key": "never-return-this"},
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertNotIn("never-return-this", response.text)
        mock_store.assert_called_once_with(
            "payments-api",
            "api_key",
            {"api_key": "never-return-this"},
        )

    def test_validation_errors_do_not_echo_secret_input(self):
        app.dependency_overrides[require_local_admin] = lambda: "local-admin"

        response = self.client.post(
            "/vault/secrets",
            json={
                "name": "payments-api",
                "secret_type": "api_key",
                "values": {"api_key": {"value": "never-echo-this"}},
            },
        )

        self.assertEqual(response.status_code, 422)
        self.assertNotIn("never-echo-this", response.text)

    def test_unauthorized_credentials_denied(self):
        with patch("app.auth.AUTH_FILE") as auth_file:
            auth_file.exists.return_value = True
            auth_file.read_text.side_effect = OSError("sensitive detail")
            response = self.client.get("/credentials")
        self.assertIn(response.status_code, (401, 503))

    @patch("app.api.list_credentials")
    def test_listing_has_no_passwords(self, mock_list):
        app.dependency_overrides[require_local_admin] = lambda: "local-admin"
        mock_list.return_value = [{"name": "database", "username": "finops_app"}]

        response = self.client.get("/credentials")

        self.assertEqual(response.status_code, 200)
        self.assertNotIn("password", response.text)
        self.assertNotIn("encrypted_password", response.text)

    @patch("app.api.store_credential")
    @patch("app.api.generate_password")
    def test_create_generates_password_and_does_not_return_it(
        self,
        mock_generate,
        mock_store,
    ):
        app.dependency_overrides[require_local_admin] = lambda: "local-admin"
        mock_generate.return_value = "GeneratedDemoPassword1!"

        response = self.client.post(
            "/credentials",
            json={"name": "database", "username": "finops_app"},
        )

        self.assertEqual(response.status_code, 200)
        mock_store.assert_called_once_with(
            "database",
            "finops_app",
            "GeneratedDemoPassword1!",
        )
        self.assertNotIn("GeneratedDemoPassword1!", response.text)

    @patch("app.api.verify_database_connection", return_value=True)
    @patch("app.api.store_credential")
    @patch("app.api.update_database_password")
    @patch("app.api.generate_password", return_value="NewPassword123!")
    @patch("app.api.retrieve_credential")
    def test_database_rotation_success(
        self,
        mock_retrieve,
        mock_generate,
        mock_update,
        mock_store,
        mock_verify,
    ):
        app.dependency_overrides[require_local_admin] = lambda: "local-admin"
        mock_retrieve.return_value = {
            "username": "finops_app",
            "password": "OldPassword123!",
        }

        response = self.client.post(
            "/credentials/postgres_finops_app/rotate"
        )

        self.assertEqual(response.status_code, 200)
        mock_update.assert_called_once_with("finops_app", "NewPassword123!")
        mock_store.assert_called_once_with(
            "postgres_finops_app",
            "finops_app",
            "NewPassword123!",
        )
        mock_verify.assert_called_once_with("finops_app", "NewPassword123!")

    @patch("app.api.store_credential")
    @patch("app.api.update_database_password")
    @patch("app.api.generate_password", return_value="NewPassword123!")
    @patch("app.api.retrieve_credential")
    def test_database_rotation_rolls_back_after_verification_failure(
        self,
        mock_retrieve,
        mock_generate,
        mock_update,
        mock_store,
    ):
        app.dependency_overrides[require_local_admin] = lambda: "local-admin"
        mock_retrieve.return_value = {
            "username": "finops_app",
            "password": "OldPassword123!",
        }
        with patch("app.api.verify_database_connection", return_value=False):
            response = self.client.post(
                "/credentials/postgres_finops_app/rotate"
            )

        self.assertEqual(response.status_code, 502)
        calls = [call.args for call in mock_update.call_args_list]
        self.assertIn(("finops_app", "OldPassword123!"), calls)


if __name__ == "__main__":
    unittest.main()

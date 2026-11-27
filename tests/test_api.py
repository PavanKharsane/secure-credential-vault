import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.api import app
from app.auth import require_local_admin


class ApiTest(unittest.TestCase):

    def setUp(self):
        self.client = TestClient(app)

    def tearDown(self):
        app.dependency_overrides.clear()

    def test_health_is_public_and_local(self):
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "ok")

    def test_interface_exposes_sensitive_output_controls(self):
        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertIn('id="forget-token"', response.text)
        self.assertIn('id="clear-output"', response.text)
        self.assertIn("Retrieved passwords clear from this view after 30 seconds.", response.text)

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

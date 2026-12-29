import unittest
from unittest.mock import Mock, patch

from app.firebase.admin import get_firestore_client


class FirebaseAdminTests(unittest.TestCase):
    def test_firestore_credential_refresh_configures_google_auth_no_proxy_first(self):
        credential = Mock(valid=False)
        app = Mock()
        app.credential.get_credential.return_value = credential
        events = []
        configure = Mock(side_effect=lambda: events.append("configure"))
        credential.refresh.side_effect = lambda request: events.append("refresh")

        with patch("app.firebase.admin.get_firebase_app", return_value=app), patch(
            "app.firebase.admin._configure_firebase_auth_no_proxy", configure
        ), patch("app.firebase.admin.firestore.client", return_value="firestore-client"):
            result = get_firestore_client()

        self.assertEqual(result, "firestore-client")
        configure.assert_called_once_with()
        self.assertEqual(events, ["configure", "refresh"])
        credential.refresh.assert_called_once()


if __name__ == "__main__":
    unittest.main()

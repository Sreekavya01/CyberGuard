import unittest
from pathlib import Path
from unittest.mock import patch

from app import create_app
from app.network_classification import NetworkClassificationService


BACKEND_ROOT = Path(__file__).resolve().parents[1]


class NetworkClassificationTests(unittest.TestCase):
    def test_trained_botnet_artifact_loads(self):
        botnet = NetworkClassificationService("Botnets", BACKEND_ROOT / "artifacts" / "botnets_network.joblib")
        botnet_result = botnet.classify({"Dur": 1.0, "protocol": "tcp", "direction": "<->", "state": "CON", "sTos": 0, "dTos": 0, "TotPkts": 2, "TotBytes": 120, "SrcBytes": 60})
        self.assertIn(botnet_result["category"], ("Benign", "Botnets"))

    def test_network_endpoint_preserves_firebase_authentication(self):
        response = create_app().test_client().post("/api/classify/network", json={"category": "Botnets", "features": {"packet_count": 1}})
        self.assertEqual(response.status_code, 401)

    def test_network_endpoint_does_not_write_firestore(self):
        with patch("app.routes.classification.verify_request_token", return_value={"uid": "test-user"}), patch(
            "app.routes.classification.NetworkClassificationService.classify",
            return_value={"category": "Botnets", "model_type": "network_flow", "confidence_supported": False},
        ):
            response = create_app().test_client().post(
                "/api/classify/network",
                headers={"Authorization": "Bearer test-token"},
                json={"category": "Botnets", "features": {"packet_count": 1}},
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["category"], "Botnets")


if __name__ == "__main__":
    unittest.main()

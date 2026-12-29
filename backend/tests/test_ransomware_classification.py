import unittest
from pathlib import Path
from unittest.mock import patch

import joblib

from app import create_app
from app.ransomware_classification import RansomwareClassificationService


ROOT = Path(__file__).resolve().parents[1]
ARTIFACT = ROOT / "artifacts" / "ransomware_behavioral.joblib"


class RansomwareClassificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = joblib.load(ARTIFACT)
        cls.features = {column: 1 for column in cls.bundle["feature_columns"]}

    def test_artifact_and_preprocessing_load(self):
        result = RansomwareClassificationService(ARTIFACT).classify(self.features)
        self.assertIn(result["category"], ("Ransomware", "Benign", "Unknown"))
        self.assertEqual(result["model_type"], "behavioral_numerical")

    def test_valid_and_unknown_classification(self):
        service = RansomwareClassificationService(ARTIFACT)
        self.assertEqual(service.classify(self.features)["category"], "Ransomware")
        self.assertEqual(service.classify({column: 0 for column in self.bundle["feature_columns"]})["category"], "Unknown")

    def test_invalid_input(self):
        with self.assertRaises(ValueError):
            RansomwareClassificationService(ARTIFACT).classify({"not_a_feature": 1})

    def test_endpoint_preserves_authentication_and_has_no_firestore_write(self):
        app = create_app()
        self.assertEqual(app.test_client().post("/api/classify/ransomware", json={"features": self.features}).status_code, 401)
        with patch("app.routes.classification.verify_request_token", return_value={"uid": "test-user"}), patch(
            "app.routes.classification.ThreatStore.save_classification", side_effect=AssertionError("Firestore must not be used")
        ):
            response = app.test_client().post(
                "/api/classify/ransomware",
                headers={"Authorization": "Bearer test-token"},
                json={"features": self.features},
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["category"], "Ransomware")


if __name__ == "__main__":
    unittest.main()

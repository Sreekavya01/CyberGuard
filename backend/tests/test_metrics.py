import unittest
from unittest.mock import patch
from google.api_core.exceptions import ResourceExhausted

from app import create_app
from app.routes.metrics import _count_approved_training, _count_firestore_categories


class FakeSnapshot:
    def __init__(self, data):
        self.data = data

    def to_dict(self):
        return self.data


class FakeCollection:
    def __init__(self, records):
        self.records = records

    def stream(self, timeout=None):
        return iter([FakeSnapshot(record) for record in self.records])

    def where(self, field, operator, value):
        return FakeCollection([record for record in self.records if record.get(field) == value])

    def count(self, alias=None):
        return FakeAggregationQuery(self)


class FakeAggregationResult:
    def __init__(self, value):
        self.value = value


class FakeAggregationQuery:
    def __init__(self, query):
        self.query = query

    def count(self, alias=None):
        return self

    def get(self, timeout=None):
        return [[FakeAggregationResult(len(self.query.records))]]


class FakeFirestore:
    def __init__(self):
        self.collections = {
            "threats": [
                {"category": "Malware"}, {"category": "Malware"}, {"category": "Phishing"},
                {"category": "Botnets"}, {"category": "Ransomware"}, {"category": "Spam"},
            ],
        }

    def collection(self, name):
        return FakeCollection(self.collections[name])


class MetricsTests(unittest.TestCase):
    def test_firestore_counts_include_only_live_category_records(self):
        with patch("app.routes.metrics.get_firestore_client", return_value=FakeFirestore()):
            counts, total_count = _count_firestore_categories()
        self.assertEqual(counts, {"Malware": 2, "Phishing": 1, "Ransomware": 1, "Botnets": 1})
        self.assertEqual(total_count, 6)

    def test_firestore_counts_use_bounded_aggregation_queries_not_document_streams(self):
        firestore = FakeFirestore()
        with patch("app.routes.metrics.get_firestore_client", return_value=firestore):
            counts, total_count = _count_firestore_categories()
        self.assertEqual(sum(counts.values()), 5)
        self.assertEqual(total_count, 6)

    def test_approved_training_count_uses_review_status_not_firestore_threats(self):
        counts = _count_approved_training()
        self.assertEqual(counts["Spam"], 642)
        self.assertEqual(counts["Malware"], 53)
        self.assertEqual(counts["Ransomware"], 0)
        self.assertGreater(counts["Phishing"], 0)

    def test_endpoint_requires_authentication(self):
        response = create_app().test_client().get("/api/metrics/category-counts")
        self.assertEqual(response.status_code, 401)

    def test_authenticated_endpoint_returns_separate_count_domains(self):
        with patch("app.routes.metrics.verify_request_token", return_value={"uid": "test-user"}), patch(
            "app.routes.metrics._count_firestore_categories", return_value=({"Malware": 1, "Phishing": 2, "Ransomware": 3, "Botnets": 4}, 10)
        ), patch(
            "app.routes.metrics._count_approved_training", return_value={"Phishing": 6, "Spam": 7, "Malware": 8, "Ransomware": 0}
        ):
            response = create_app().test_client().get("/api/metrics/category-counts", headers={"Authorization": "Bearer test-token"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["live_threats"], {"Malware": 1, "Phishing": 2, "Ransomware": 3, "Botnets": 4})
        self.assertEqual(response.get_json()["live_threat_total"], 10)
        self.assertEqual(response.get_json()["approved_training"]["Spam"], 7)

    def test_endpoint_returns_explicit_quota_status(self):
        with patch("app.routes.metrics.verify_request_token", return_value={"uid": "test-user"}), patch(
            "app.routes.metrics._count_firestore_categories", side_effect=ResourceExhausted("quota")
        ):
            response = create_app().test_client().get(
                "/api/metrics/category-counts", headers={"Authorization": "Bearer test-token"}
            )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json()["metrics_status"], "quota_exceeded")
        self.assertEqual(response.get_json()["retry_after_seconds"], 60)


if __name__ == "__main__":
    unittest.main()

import unittest
from unittest.mock import patch

import requests

from app import create_app
from app.integrations.ransomware_live import (
    RansomwareLiveAPIError,
    RansomwareLiveClient,
    RansomwareLiveThreatStore,
    ingest_ransomware_live,
    parse_recent_victims,
)


class FakeResponse:
    def __init__(self, payload, error=None):
        self.payload = payload
        self.error = error

    def raise_for_status(self):
        if self.error:
            raise self.error

    def json(self):
        return self.payload


class FakeSession:
    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.calls = []

    def get(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        if self.error:
            raise self.error
        return self.response


class FakeSnapshot:
    def __init__(self, document_id, exists=False):
        self.id = document_id
        self.exists = exists


class FakeReference:
    def __init__(self, document_id):
        self.id = document_id


class FakeBatch:
    def __init__(self, writes):
        self.writes = writes

    def create(self, reference, document):
        self.writes.append((reference.id, document))

    def commit(self, timeout=None):
        return None


class FakeCollection:
    def document(self, document_id):
        return FakeReference(document_id)


class FakeFirestore:
    def __init__(self, existing=None):
        self.existing = set(existing or [])
        self.writes = []
        self.read_sizes = []

    def collection(self, _name):
        return FakeCollection()

    def get_all(self, references, timeout=None):
        self.read_sizes.append(len(references))
        return [FakeSnapshot(reference.id, reference.id in self.existing) for reference in references]

    def batch(self):
        return FakeBatch(self.writes)


def valid_record(index=1):
    return {
        "victim": f"victim-{index}",
        "group": "Example Group",
        "attackdate": "2026-12-08",
        "country": "IN",
        "metadata": {"victim": f"victim-{index}", "group": "Example Group"},
    }


class RansomwareLiveTests(unittest.TestCase):
    def test_parser_accepts_documented_fields_and_skips_incomplete_records(self):
        result = parse_recent_victims([valid_record(), {"victim": "missing-group"}, "bad"])
        self.assertEqual(result["fetched"], 3)
        self.assertEqual(result["valid"], 1)
        self.assertEqual(result["skipped"], 2)
        self.assertEqual(result["records"][0]["victim"], "victim-1")

    def test_client_fetches_only_the_recent_victims_endpoint(self):
        session = FakeSession(FakeResponse([valid_record()]))
        result = RansomwareLiveClient(session=session).fetch_recent_victims()
        self.assertEqual(result["valid"], 1)
        self.assertIn("recentvictims", session.calls[0][0][0])
        self.assertEqual(session.calls[0][1]["timeout"], 30)

    def test_client_reports_network_errors(self):
        with self.assertRaises(RansomwareLiveAPIError):
            RansomwareLiveClient(session=FakeSession(error=requests.Timeout("timeout"))).fetch_recent_victims()

    def test_store_is_deterministic_and_labels_claims(self):
        record = valid_record()
        firestore = FakeFirestore()
        result = RansomwareLiveThreatStore(client_factory=lambda: firestore).save_many([record])
        self.assertEqual(result["imported"], 1)
        document_id, document = firestore.writes[0]
        self.assertTrue(document_id.startswith("ransomware-live-"))
        self.assertEqual(document["category"], "Ransomware")
        self.assertEqual(document["source"], "Ransomware.live")
        self.assertEqual(document["status"], "Reported victim claim")
        self.assertEqual(document["claimStatus"], "Reported, not independently verified")
        self.assertEqual(RansomwareLiveThreatStore.document_id(record), document_id)

    def test_store_deduplicates_without_overwriting_other_ids(self):
        record = valid_record()
        document_id = RansomwareLiveThreatStore.document_id(record)
        firestore = FakeFirestore(existing=[document_id, "urlhaus-existing"])
        result = RansomwareLiveThreatStore(client_factory=lambda: firestore).save_many([record])
        self.assertEqual(result, {"imported": 0, "duplicates": 1, "failed": 0})
        self.assertEqual(firestore.writes, [])

    def test_ingestion_caps_processing_at_one_hundred(self):
        records = [valid_record(index) for index in range(150)]
        client = type("Client", (), {"fetch_recent_victims": lambda self: {"fetched": 150, "valid": 150, "skipped": 0, "records": records}})()
        selected = []
        store = type("Store", (), {"save_many": lambda self, values: selected.extend(values) or {"imported": len(values), "duplicates": 0, "failed": 0}})()
        result = ingest_ransomware_live(client=client, store=store)
        self.assertEqual(result["processed"], 100)
        self.assertEqual(len(selected), 100)

    def test_authenticated_endpoint_returns_ingestion_counts(self):
        with patch("app.routes.ransomware_live.verify_request_token", return_value={"uid": "test-user"}), patch(
            "app.routes.ransomware_live.ingest_ransomware_live",
            return_value={"source": "Ransomware.live", "fetched": 1, "valid": 1, "processed": 1, "imported": 1, "duplicates": 0, "skipped": 0, "failed": 0},
        ):
            response = create_app().test_client().post(
                "/api/ingest/ransomware-live", headers={"Authorization": "Bearer test-token"}
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["source"], "Ransomware.live")

    def test_unauthenticated_endpoint_returns_401(self):
        response = create_app().test_client().post("/api/ingest/ransomware-live")
        self.assertEqual(response.status_code, 401)


if __name__ == "__main__":
    unittest.main()

import unittest
from unittest.mock import patch

import requests

from app import create_app
from app.integrations.threatfox import (
    ThreatFoxAPIError,
    ThreatFoxClient,
    ThreatFoxStore,
    ingest_threatfox,
    parse_get_iocs_response,
)


def ioc_record(index="1", threat_type="botnet_cc"):
    return {
        "id": index,
        "ioc": f"c2-{index}.example.test",
        "threat_type": threat_type,
        "ioc_type": "domain",
        "malware": "win.example",
        "malware_printable": "Example Family",
        "confidence_level": 80,
        "first_seen": "2026-12-09 10:00:00 UTC",
        "last_seen": None,
        "reporter": "abuse_ch",
        "tags": ["example", "c2"],
        "reference": "https://example.test/report",
    }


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

    def post(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        if self.error:
            raise self.error
        return self.response


class FakeSnapshot:
    def __init__(self, document_id, exists=False, data=None):
        self.id = document_id
        self.exists = exists
        self._data = data or {}

    def to_dict(self):
        return dict(self._data)


class FakeReference:
    def __init__(self, document_id, firestore=None, collection_name=None):
        self.id = document_id
        self.firestore = firestore
        self.collection_name = collection_name

    def get(self):
        data = self.firestore.state.get((self.collection_name, self.id))
        return FakeSnapshot(self.id, data is not None, data)

    def set(self, data, merge=False):
        current = self.firestore.state.get((self.collection_name, self.id), {}) if merge else {}
        self.firestore.state[(self.collection_name, self.id)] = {**current, **data}


class FakeBatch:
    def __init__(self, writes, owner=None):
        self.writes = writes
        self.owner = owner

    def create(self, reference, document):
        self.writes.append((reference.id, document))

    def commit(self, timeout=None):
        if self.owner and self.owner.fail_commit:
            raise RuntimeError("simulated partial Firestore write failure")
        return None


class FakeCollection:
    def __init__(self, firestore, name):
        self.firestore = firestore
        self.name = name

    def document(self, document_id):
        return FakeReference(document_id, self.firestore, self.name)


class FakeFirestore:
    def __init__(self, existing=None):
        self.existing = set(existing or [])
        self.writes = []
        self.read_sizes = []
        self.batch_count = 0
        self.state = {}
        self.fail_commit = False

    def collection(self, name):
        return FakeCollection(self, name)

    def get_all(self, references, timeout=None):
        self.read_sizes.append(len(references))
        return [FakeSnapshot(reference.id, reference.id in self.existing) for reference in references]

    def batch(self):
        self.batch_count += 1
        return FakeBatch(self.writes, self)


class ThreatFoxTests(unittest.TestCase):
    def test_parser_keeps_only_botnet_cc_and_skips_malformed_rows(self):
        payload = {"query_status": "ok", "data": [ioc_record(), ioc_record("2", "payload_delivery"), {"id": "3", "threat_type": "botnet_cc"}, "bad"]}
        result = parse_get_iocs_response(payload)
        self.assertEqual(result["fetched"], 4)
        self.assertEqual(result["valid"], 1)
        self.assertEqual(result["skipped"], 3)
        self.assertEqual(result["records"][0]["threatfox_id"], "1")

    def test_parser_rejects_invalid_api_response(self):
        with self.assertRaises(ThreatFoxAPIError):
            parse_get_iocs_response({"query_status": "error", "data": []})

    def test_client_posts_get_iocs_for_one_day_with_auth_key(self):
        session = FakeSession(FakeResponse({"query_status": "ok", "data": [ioc_record()]}))
        with patch("app.integrations.threatfox.settings.ABUSECH_AUTH_KEY", "secret-test-key"):
            result = ThreatFoxClient(session=session).fetch_recent_iocs()
        self.assertEqual(result["valid"], 1)
        args, kwargs = session.calls[0]
        self.assertIn("threatfox-api.abuse.ch/api/v1", args[0])
        self.assertEqual(kwargs["json"], {"query": "get_iocs", "days": 1})
        self.assertEqual(kwargs["headers"]["Auth-Key"], "secret-test-key")
        self.assertEqual(kwargs["timeout"], 30)

    def test_client_reports_timeout(self):
        with patch("app.integrations.threatfox.settings.ABUSECH_AUTH_KEY", "secret-test-key"), self.assertRaises(ThreatFoxAPIError):
            ThreatFoxClient(session=FakeSession(error=requests.Timeout("timeout"))).fetch_recent_iocs()

    def test_store_persists_all_required_fields_and_deduplicates(self):
        record = parse_get_iocs_response({"query_status": "ok", "data": [ioc_record()]})["records"][0]
        firestore = FakeFirestore()
        result = ThreatFoxStore(client_factory=lambda: firestore).save_many([record, record])
        self.assertEqual(result, {"imported": 1, "duplicates": 1, "failed": 0})
        document_id, document = firestore.writes[0]
        self.assertTrue(document_id.startswith("threatfox-"))
        self.assertEqual(document["category"], "Botnets")
        self.assertEqual(document["externalSource"], "ThreatFox")
        self.assertEqual(document["threatfoxId"], "1")
        self.assertEqual(document["iocType"], "domain")
        self.assertEqual(document["confidenceLevel"], 80)
        self.assertEqual(document["tags"], ["example", "c2"])

    def test_store_uses_bounded_batches_and_does_not_collide_with_other_sources(self):
        records = [parse_get_iocs_response({"query_status": "ok", "data": [ioc_record(str(index))]})["records"][0] for index in range(205)]
        firestore = FakeFirestore(existing=["urlhaus-existing", "phishing-database-existing", "ransomware-live-existing"])
        result = ThreatFoxStore(client_factory=lambda: firestore).save_many(records)
        self.assertEqual(result["imported"], 205)
        self.assertLessEqual(max(firestore.read_sizes), 100)
        self.assertEqual(firestore.batch_count, 3)
        self.assertTrue(all(document_id.startswith("threatfox-") for document_id, _ in firestore.writes))

    def test_ingestion_caps_processing(self):
        records = [parse_get_iocs_response({"query_status": "ok", "data": [ioc_record(str(index))]})["records"][0] for index in range(150)]
        client = type("Client", (), {"fetch_recent_iocs": lambda self: {"fetched": 150, "valid": 150, "processed": 150, "skipped": 0, "records": records}})()
        selected = []
        store = type("Store", (), {
            "load_cursor": lambda self: {"processed_ids": []},
            "save_cursor": lambda self, cursor: setattr(self, "cursor", cursor),
            "select_unprocessed": lambda self, values, processed, limit: (values[:limit], set()),
            "save_many": lambda self, values: selected.extend(values) or {"imported": len(values), "duplicates": 0, "failed": 0},
        })()
        result = ingest_threatfox(client=client, store=store)
        self.assertEqual(result["processed"], 100)
        self.assertEqual(len(selected), 100)

    def test_cursor_continues_with_the_next_batch(self):
        records = [parse_get_iocs_response({"query_status": "ok", "data": [ioc_record(str(index))]})["records"][0] for index in range(205)]
        client = type("Client", (), {"fetch_recent_iocs": lambda self: {"fetched": 205, "valid": 205, "processed": 205, "skipped": 0, "records": records}})()
        selected_batches = []

        class CursorStore:
            def __init__(self):
                self.cursor = {"processed_ids": []}

            def load_cursor(self):
                return dict(self.cursor)

            def save_cursor(self, cursor):
                self.cursor = {"processed_ids": list(cursor["processed_ids"]), "last_processed_id": cursor.get("last_processed_id")}

            def select_unprocessed(self, values, processed, limit):
                selected = [record for record in values if record["threatfox_id"].casefold() not in set(processed)][:limit]
                return selected, set()

            def save_many(self, values):
                selected_batches.append([record["threatfox_id"] for record in values])
                return {"imported": len(values), "duplicates": 0, "failed": 0}

        store = CursorStore()
        first = ingest_threatfox(client=client, store=store)
        second = ingest_threatfox(client=client, store=store)
        third = ingest_threatfox(client=client, store=store)
        self.assertEqual([first["processed"], second["processed"], third["processed"]], [100, 100, 5])
        self.assertEqual([first["remaining"], second["remaining"], third["remaining"]], [105, 5, 0])
        self.assertEqual(selected_batches[0][0], "0")
        self.assertEqual(selected_batches[1][0], "100")
        self.assertEqual(selected_batches[2][0], "200")

    def test_cursor_uses_ids_when_api_response_order_changes(self):
        records = [parse_get_iocs_response({"query_status": "ok", "data": [ioc_record(str(index))]})["records"][0] for index in range(205)]
        responses = [records, list(reversed(records)), records[50:] + records[:50]]
        selected_batches = []

        class ChangingClient:
            def __init__(self):
                self.call_count = 0

            def fetch_recent_iocs(self):
                response = responses[min(self.call_count, len(responses) - 1)]
                self.call_count += 1
                return {"fetched": len(response), "valid": len(response), "processed": len(response), "skipped": 0, "records": response}

        class CursorStore:
            def __init__(self):
                self.cursor = {"processed_ids": []}

            def load_cursor(self):
                return dict(self.cursor)

            def save_cursor(self, cursor):
                self.cursor = {"processed_ids": list(cursor["processed_ids"])}

            def select_unprocessed(self, values, processed, limit):
                selected = [record for record in values if record["threatfox_id"].casefold() not in set(processed)][:limit]
                return selected, set()

            def save_many(self, values):
                selected_batches.append([record["threatfox_id"] for record in values])
                return {"imported": len(values), "duplicates": 0, "failed": 0}

        store = CursorStore()
        client = ChangingClient()
        first = ingest_threatfox(client=client, store=store)
        second = ingest_threatfox(client=client, store=store)
        third = ingest_threatfox(client=client, store=store)
        self.assertEqual([first["processed"], second["processed"], third["processed"]], [100, 100, 5])
        self.assertEqual(set(selected_batches[0]), set(str(index) for index in range(100)))
        self.assertEqual(set(selected_batches[1]), set(str(index) for index in range(105, 205)))
        self.assertEqual(set(selected_batches[2]), set(str(index) for index in range(100, 105)))
        self.assertEqual(len(set().union(*[set(batch) for batch in selected_batches])), 205)

    def test_firestore_cursor_persists_processed_ids(self):
        firestore = FakeFirestore()
        store = ThreatFoxStore(client_factory=lambda: firestore)
        store.save_cursor({"processed_ids": {"1", "2"}, "processed_total": 2, "last_processed_id": "2"})
        self.assertEqual(store.load_cursor()["processed_ids"], ["1", "2"])

    def test_ingestion_skips_existing_documents_before_selecting_the_batch(self):
        records = [parse_get_iocs_response({"query_status": "ok", "data": [ioc_record(str(index))]})["records"][0] for index in range(150)]
        existing_ids = [ThreatFoxStore.document_id(record) for record in records[:98]]
        firestore = FakeFirestore(existing=existing_ids)
        client = type("Client", (), {"fetch_recent_iocs": lambda self: {"fetched": 150, "valid": 150, "processed": 150, "skipped": 0, "records": records}})()
        result = ingest_threatfox(client=client, store=ThreatFoxStore(client_factory=lambda: firestore))
        imported_ids = {document_id for document_id, _ in firestore.writes}
        expected_ids = {ThreatFoxStore.document_id(record) for record in records[98:]}
        self.assertEqual(result["processed"], 52)
        self.assertEqual(result["processed_total"], 150)
        self.assertEqual(result["remaining"], 0)
        self.assertEqual(result["duplicates"], 98)
        self.assertEqual(imported_ids, expected_ids)

    def test_failed_writes_do_not_advance_cursor(self):
        records = [parse_get_iocs_response({"query_status": "ok", "data": [ioc_record(str(index))]})["records"][0] for index in range(3)]
        firestore = FakeFirestore()
        firestore.fail_commit = True
        client = type("Client", (), {"fetch_recent_iocs": lambda self: {"fetched": 3, "valid": 3, "processed": 3, "skipped": 0, "records": records}})()
        store = ThreatFoxStore(client_factory=lambda: firestore)
        with self.assertRaisesRegex(Exception, "Firestore could not complete"):
            ingest_threatfox(client=client, store=store)
        self.assertNotIn(("ingestion_state", "threatfox"), firestore.state)

    def test_endpoint_requires_authentication_and_returns_counts(self):
        client = create_app().test_client()
        self.assertEqual(client.post("/api/ingest/threatfox").status_code, 401)
        with patch("app.routes.threatfox.verify_request_token", return_value={"uid": "test-user"}), patch(
            "app.routes.threatfox.ingest_threatfox",
            return_value={"source": "ThreatFox", "fetched": 1, "valid": 1, "processed": 1, "imported": 1, "duplicates": 0, "skipped": 0, "failed": 0},
        ):
            response = client.post("/api/ingest/threatfox", headers={"Authorization": "Bearer test-token"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["source"], "ThreatFox")


if __name__ == "__main__":
    unittest.main()

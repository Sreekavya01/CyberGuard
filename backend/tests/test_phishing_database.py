import unittest
from datetime import datetime, timezone
from unittest.mock import patch

import requests
from google.api_core.exceptions import ResourceExhausted

from app import create_app
from app.integrations.phishing_database import (
    PhishingDatabaseAPIError,
    PhishingDatabaseClient,
    PhishingDatabaseThreatStore,
    canonicalize_url,
    ingest_phishing_database,
    parse_active_links,
)
from app.config import settings


class FakeResponse:
    def __init__(self, text, error=None):
        self.text = text
        self.error = error
        self.status_code = 200

    def raise_for_status(self):
        if self.error:
            raise self.error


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
        self.batch_count = 0

    def collection(self, _name):
        return FakeCollection()

    def get_all(self, references, timeout=None):
        self.read_sizes.append(len(references))
        return [FakeSnapshot(reference.id, reference.id in self.existing) for reference in references]

    def batch(self):
        self.batch_count += 1
        return FakeBatch(self.writes)


class PhishingDatabaseTests(unittest.TestCase):
    def test_parse_active_links_filters_invalid_comments_and_duplicates(self):
        result = parse_active_links("""
        # official feed comment
        https://Example.COM/login
        https://example.com/login
        example.com
        ftp://example.com/file
        http://192.0.2.10/path
        """)
        self.assertEqual(result["fetched"], 5)
        self.assertEqual(result["valid"], 2)
        self.assertEqual(result["duplicates"], 1)
        self.assertEqual(result["skipped"], 2)
        self.assertEqual(result["records"][0]["canonical_url"], "https://example.com/login")

    def test_url_validation_rejects_non_http_and_credentials(self):
        self.assertIsNone(canonicalize_url("example.com"))
        self.assertIsNone(canonicalize_url("https://user:pass@example.com/login"))
        self.assertEqual(canonicalize_url("https://example.com/a#fragment"), "https://example.com/a")

    def test_client_fetches_only_official_feed_and_does_not_visit_entries(self):
        session = FakeSession(FakeResponse("https://example.com/phish\n"))
        result = PhishingDatabaseClient(session=session).fetch_active_links()
        self.assertEqual(result["valid"], 1)
        self.assertEqual(len(session.calls), 1)
        self.assertIn("phishing-links-ACTIVE.txt", session.calls[0][0][0])

    def test_client_reports_feed_unavailability(self):
        session = FakeSession(error=requests.Timeout("timeout"))
        with self.assertRaisesRegex(PhishingDatabaseAPIError, "timed out"):
            PhishingDatabaseClient(session=session).fetch_active_links()

    def test_client_rejects_non_feed_response_instead_of_importing_nothing(self):
        session = FakeSession(FakeResponse("<!doctype html><html>feed unavailable</html>"))
        with self.assertRaisesRegex(PhishingDatabaseAPIError, r"no valid HTTP\(S\) URLs"):
            PhishingDatabaseClient(session=session).fetch_active_links()

    def test_client_reports_upstream_http_status_and_reason(self):
        response = FakeResponse("rate limited")
        response.status_code = 429
        response.reason = "Too Many Requests"
        error = requests.HTTPError("429 response", response=response)
        session = FakeSession(response=FakeResponse("ignored", error=error))
        with self.assertRaisesRegex(PhishingDatabaseAPIError, r"upstream HTTP 429 Too Many Requests"):
            PhishingDatabaseClient(session=session).fetch_active_links()

    def test_store_is_deterministic_and_does_not_overwrite_other_sources(self):
        records = parse_active_links("https://example.com/phish\n")["records"]
        firestore = FakeFirestore()
        store = PhishingDatabaseThreatStore(client_factory=lambda: firestore)
        result = store.save_many(records, ingested_at=datetime(2026, 12, 8, tzinfo=timezone.utc))
        self.assertEqual(result, {"imported": 1, "duplicates": 0, "failed": 0})
        document_id, document = firestore.writes[0]
        self.assertTrue(document_id.startswith("phishing-database-"))
        self.assertEqual(document["category"], "Phishing")
        self.assertEqual(document["source"], "Phishing.Database")
        self.assertEqual(document["sourceFeed"], "phishing-links-ACTIVE.txt")
        self.assertNotEqual(document_id, "urlhaus-any-record")

        existing_store = PhishingDatabaseThreatStore(client_factory=lambda: FakeFirestore([document_id]))
        duplicate = existing_store.save_many(records)
        self.assertEqual(duplicate["imported"], 0)
        self.assertEqual(duplicate["duplicates"], 1)

    def test_store_reads_firestore_in_bounded_batches_and_reports_resource_exhaustion(self):
        records = parse_active_links("\n".join(f"https://example.com/phish-{index}" for index in range(3)))["records"]

        class ExhaustedFirestore(FakeFirestore):
            def get_all(self, references, timeout=None):
                self.last_read_size = len(references)
                raise ResourceExhausted("Firestore quota exhausted")

        firestore = ExhaustedFirestore()
        with self.assertRaisesRegex(Exception, "resource or quota was exhausted") as raised:
            PhishingDatabaseThreatStore(client_factory=lambda: firestore).save_many(records)
        self.assertEqual(raised.exception.status, "resource_exhausted")
        self.assertLessEqual(firestore.last_read_size, 100)

    def test_store_uses_bounded_read_and_write_batches(self):
        records = parse_active_links("\n".join(f"https://example.com/batch-{index}" for index in range(205)))["records"]
        firestore = FakeFirestore()
        result = PhishingDatabaseThreatStore(client_factory=lambda: firestore).save_many(records)
        self.assertEqual(result["imported"], 205)
        self.assertLessEqual(max(firestore.read_sizes), settings.FIRESTORE_BATCH_SIZE)
        self.assertEqual(firestore.batch_count, 3)

    def test_ingestion_returns_counts(self):
        client = type("Client", (), {"fetch_active_links": lambda self: {"fetched": 4, "valid": 2, "skipped": 1, "duplicates": 1, "records": [{"original_url": "https://example.com/a", "canonical_url": "https://example.com/a"}, {"original_url": "https://example.com/b", "canonical_url": "https://example.com/b"}]}})()
        store = type("Store", (), {"load_cursor": lambda self: {"next_offset": 0}, "save_cursor": lambda self, cursor: None, "save_many": lambda self, records: {"imported": 1, "duplicates": 1, "failed": 0}})()
        result = ingest_phishing_database(client=client, store=store)
        self.assertEqual(result["source"], "Phishing.Database")
        self.assertEqual(result["valid"], 2)
        self.assertEqual(result["processed"], 2)
        self.assertEqual(result["imported"], 1)
        self.assertEqual(result["duplicates"], 2)

    def test_cursor_persists_across_repeated_fetches(self):
        records = [{"original_url": f"https://example.com/cursor-{index}", "canonical_url": f"https://example.com/cursor-{index}"} for index in range(5)]
        client = type("Client", (), {"fetch_active_links": lambda self: {"fetched": 5, "valid": 5, "skipped": 0, "duplicates": 0, "records": records}})()

        class CursorStore:
            def __init__(self):
                self.cursor = {"next_offset": 0}
                self.selected = []

            def load_cursor(self):
                return dict(self.cursor)

            def save_cursor(self, cursor):
                self.cursor = dict(cursor)

            def save_many(self, selected):
                self.selected.append([record["canonical_url"] for record in selected])
                return {"imported": len(selected), "duplicates": 0, "failed": 0}

        store = CursorStore()
        with patch.object(settings, "PHISHING_DATABASE_MAX_RECORDS_PER_FETCH", 2):
            first = ingest_phishing_database(client=client, store=store)
            second = ingest_phishing_database(client=client, store=store)
            third = ingest_phishing_database(client=client, store=store)
        self.assertEqual([first["processed"], second["processed"], third["processed"]], [2, 2, 1])
        self.assertEqual([first["remaining"], second["remaining"], third["remaining"]], [3, 1, 0])
        self.assertEqual(store.selected[0], ["https://example.com/cursor-0", "https://example.com/cursor-1"])
        self.assertEqual(store.selected[1], ["https://example.com/cursor-2", "https://example.com/cursor-3"])

    def test_fetch_limit_is_hard_capped_at_one_thousand(self):
        records = [{"original_url": f"https://example.com/limit-{index}", "canonical_url": f"https://example.com/limit-{index}"} for index in range(1200)]
        client = type("Client", (), {"fetch_active_links": lambda self: {"fetched": 1200, "valid": 1200, "skipped": 0, "duplicates": 0, "records": records}})()
        selected = []
        store = type("Store", (), {"load_cursor": lambda self: {"next_offset": 0}, "save_cursor": lambda self, cursor: None, "save_many": lambda self, records: selected.extend(records) or {"imported": len(records), "duplicates": 0, "failed": 0}})()
        with patch.object(settings, "PHISHING_DATABASE_MAX_RECORDS_PER_FETCH", 5000):
            result = ingest_phishing_database(client=client, store=store)
        self.assertEqual(result["processed"], 1000)
        self.assertEqual(len(selected), 1000)
        self.assertEqual(result["remaining"], 200)

    def test_endpoint_requires_authentication_and_accepts_authenticated_ingestion(self):
        client = create_app().test_client()
        self.assertEqual(client.post("/api/ingest/phishing-database").status_code, 401)
        with patch("app.routes.phishing_database.verify_request_token", return_value={"uid": "test-user"}), patch(
            "app.routes.phishing_database.ingest_phishing_database",
            return_value={"source": "Phishing.Database", "fetched": 1, "valid": 1, "imported": 1, "duplicates": 0, "skipped": 0, "failed": 0},
        ):
            response = client.post("/api/ingest/phishing-database", headers={"Authorization": "Bearer test-token"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["source"], "Phishing.Database")

    def test_endpoint_returns_safe_resource_exhaustion_details(self):
        from app.integrations.phishing_database import PhishingDatabaseIngestionError

        with patch("app.routes.phishing_database.verify_request_token", return_value={"uid": "test-user"}), patch(
            "app.routes.phishing_database.ingest_phishing_database",
            side_effect=PhishingDatabaseIngestionError("Firestore resource quota exhausted.", status="resource_exhausted"),
        ):
            response = create_app().test_client().post(
                "/api/ingest/phishing-database",
                headers={"Authorization": "Bearer test-token"},
            )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json(), {"error": "Firestore resource quota exhausted.", "firestore_status": "resource_exhausted"})

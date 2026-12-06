import unittest
from unittest.mock import patch

from firebase_admin import auth

from app import create_app
from app.config import settings
from app.firebase.admin import FirebaseAuthenticationError, verify_request_token
from app.integrations.urlhaus import URLhausClient, URLhausConfigurationError, URLhausThreatStore, ingest_recent_urlhaus_records


class FakeResponse:
    def __init__(self, body, status_code=200):
        self.content = body.encode("utf-8")
        self.status_code = status_code
        self.headers = {"Content-Type": "application/json"}
        self.ok = 200 <= status_code < 400

    def json(self):
        import json
        return json.loads(self.content.decode("utf-8"))


class FakeSession:
    def __init__(self, response):
        self.response = response
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.response


class FakeStore:
    def save_many(self, records, deadline=None):
        return {"imported": 1, "duplicates": len(records) - 1, "firestore_read_seconds": 0.01, "firestore_write_seconds": 0.02}


class FakeSnapshot:
    def __init__(self, document_id, exists, data=None):
        self.id = document_id
        self.exists = exists
        self._data = data or {}

    def to_dict(self):
        return self._data


class FakeReference:
    def __init__(self, document_id):
        self.id = document_id


class FakeBatch:
    def __init__(self):
        self.created = []

    def create(self, reference, document):
        self.created.append((reference, document))

    def commit(self, timeout=None):
        return []


class FakeFirestoreClient:
    def __init__(self, existing_ids=None, threat_snapshots=None):
        self.batch_instance = FakeBatch()
        self.existing_ids = set(existing_ids or [])
        self.threat_snapshots = threat_snapshots or []

    def collection(self, _name):
        return self

    def document(self, document_id):
        return FakeReference(document_id)

    def get_all(self, references, timeout=None):
        return [FakeSnapshot(reference.id, reference.id in self.existing_ids) for reference in references]

    def stream(self, timeout=None):
        return iter(self.threat_snapshots)

    def batch(self):
        return self.batch_instance


class URLhausTests(unittest.TestCase):
    def test_urlhaus_client_bypasses_inherited_proxy_by_default(self):
        client = URLhausClient()
        self.assertFalse(client.session.trust_env)

    def test_firebase_auth_hosts_are_added_to_proxy_bypass_without_exposing_secrets(self):
        with patch.dict("os.environ", {"NO_PROXY": "localhost", "no_proxy": "localhost"}, clear=False):
            with patch("app.firebase.admin.get_firebase_app", return_value=object()), patch(
                "app.firebase.admin.auth.verify_id_token", return_value={"uid": "test-user"}
            ):
                verify_request_token("Bearer test-token")

            self.assertIn("localhost", __import__("os").environ["NO_PROXY"])
            self.assertIn("www.googleapis.com", __import__("os").environ["NO_PROXY"])
            self.assertIn("identitytoolkit.googleapis.com", __import__("os").environ["NO_PROXY"])

    def test_firebase_token_verification_accepts_bearer_token(self):
        with patch("app.firebase.admin.get_firebase_app", return_value=object()), patch(
            "app.firebase.admin.auth.verify_id_token", return_value={"uid": "test-user"}
        ) as verify:
            result = verify_request_token("Bearer test-token")
        self.assertEqual(result["uid"], "test-user")
        verify.assert_called_once()
        self.assertEqual(verify.call_args.args[0], "test-token")
        self.assertTrue(verify.call_args.kwargs["check_revoked"])

    def test_firebase_token_verification_rejects_expired_token(self):
        with patch("app.firebase.admin.get_firebase_app", return_value=object()), patch(
            "app.firebase.admin.auth.verify_id_token",
            side_effect=auth.ExpiredIdTokenError("expired", None),
        ):
            with self.assertRaises(FirebaseAuthenticationError):
                verify_request_token("Bearer expired-token")

    def test_firebase_token_verification_rejects_invalid_token(self):
        with patch("app.firebase.admin.get_firebase_app", return_value=object()), patch(
            "app.firebase.admin.auth.verify_id_token", side_effect=auth.InvalidIdTokenError("invalid")
        ):
            with self.assertRaises(FirebaseAuthenticationError):
                verify_request_token("Bearer invalid-token")

    def test_firebase_token_verification_rejects_revoked_token(self):
        with patch("app.firebase.admin.get_firebase_app", return_value=object()), patch(
            "app.firebase.admin.auth.verify_id_token",
            side_effect=auth.RevokedIdTokenError("revoked"),
        ):
            with self.assertRaises(FirebaseAuthenticationError):
                verify_request_token("Bearer revoked-token")

    def test_firebase_auth_service_failure_is_not_reported_as_invalid_token(self):
        from app.firebase.admin import FirebaseConfigurationError

        with patch("app.firebase.admin.get_firebase_app", return_value=object()), patch(
            "app.firebase.admin.auth.verify_id_token",
            side_effect=auth.CertificateFetchError("certificate service unavailable", None),
        ):
            with self.assertRaises(FirebaseConfigurationError):
                verify_request_token("Bearer test-token")

    def test_ingestion_endpoint_requires_firebase_authentication(self):
        response = create_app().test_client().post("/api/ingest/urlhaus")
        self.assertEqual(response.status_code, 401)

    def test_authenticated_urlhaus_ingestion_request_is_accepted(self):
        with patch("app.routes.urlhaus.verify_request_token", return_value={"uid": "test-user"}), patch(
            "app.routes.urlhaus.ingest_recent_urlhaus_records",
            return_value={"fetched": 0, "imported": 0, "duplicates": 0, "alerts_imported": 0},
        ):
            response = create_app().test_client().post(
                "/api/ingest/urlhaus", headers={"Authorization": "Bearer test-token"}
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["source"], "URLhaus")

    def test_mark_alert_read_requires_firebase_authentication(self):
        response = create_app().test_client().patch("/api/alerts/alert-test/read")
        self.assertEqual(response.status_code, 401)

    def test_mark_alert_read_returns_401_for_revoked_token(self):
        with patch(
            "app.routes.alerts.verify_request_token",
            side_effect=FirebaseAuthenticationError("revoked"),
        ):
            response = create_app().test_client().patch(
                "/api/alerts/alert-test/read",
                headers={"Authorization": "Bearer revoked-token"},
            )
        self.assertEqual(response.status_code, 401)

    def test_urlhaus_returns_401_for_expired_token(self):
        with patch(
            "app.routes.urlhaus.verify_request_token",
            side_effect=FirebaseAuthenticationError("expired"),
        ):
            response = create_app().test_client().post(
                "/api/ingest/urlhaus",
                headers={"Authorization": "Bearer expired-token"},
            )
        self.assertEqual(response.status_code, 401)

    def test_mark_alert_read_patch_preflight_allows_configured_local_origin(self):
        response = create_app().test_client().options(
            "/api/alerts/alert-test/read",
            headers={
                "Origin": "http://127.0.0.1:5173",
                "Access-Control-Request-Method": "PATCH",
                "Access-Control-Request-Headers": "authorization",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get("Access-Control-Allow-Origin"), "http://127.0.0.1:5173")
        self.assertIn("PATCH", response.headers.get("Access-Control-Allow-Methods", ""))

    def test_missing_auth_key_is_safe(self):
        with patch.object(settings, "ABUSECH_AUTH_KEY", ""):
            with self.assertRaises(URLhausConfigurationError):
                URLhausClient().fetch_recent()

    def test_json_feed_uses_auth_header_and_separate_timeout(self):
        body = '{"query_status":"ok","urls":[{"id":"1","date_added":"2026-12-05 10:00:00 UTC","url":"https://example.test/a","url_status":"online","threat":"malware_download","tags":["exe"],"urlhaus_reference":"https://urlhaus.abuse.ch/url/1/","reporter":"reporter"},{"id":"2","date_added":"2026-12-05 10:01:00 UTC","url":"https://example.test/b","url_status":"online","threat":"phishing","tags":[],"urlhaus_reference":"https://urlhaus.abuse.ch/url/2/","reporter":"reporter"}]}'
        session = FakeSession(FakeResponse(body))
        with patch.object(settings, "ABUSECH_AUTH_KEY", "test-key"), patch.object(settings, "URLHAUS_API_URL", "https://feed.test/limit/{limit}/"), patch.object(settings, "URLHAUS_CONNECT_TIMEOUT_SECONDS", 3), patch.object(settings, "URLHAUS_READ_TIMEOUT_SECONDS", 7):
            records = URLhausClient(session=session).fetch_recent()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["urlhaus_id"], 1)
        request_url, options = session.calls[0]
        self.assertIn("/limit/100/", request_url)
        self.assertEqual(options["headers"]["Auth-Key"], "test-key")
        self.assertEqual(options["timeout"], (3, 7))

    def test_ingestion_counts_from_confirmed_store_result(self):
        records = [{"url": "https://example.test/a", "threat": "malware_download"}, {"url": "https://example.test/b", "threat": "malware_download"}]
        fake_client = type("FakeClient", (), {"fetch_recent": lambda self, limit=None, deadline=None: records})()
        result = ingest_recent_urlhaus_records(client=fake_client, store=FakeStore())
        self.assertEqual(result["fetched"], 2)
        self.assertEqual(result["imported"], 1)
        self.assertEqual(result["duplicates"], 1)
        self.assertEqual(result["timings"]["firestore_write_seconds"], 0.02)

    def test_firestore_store_uses_bulk_read_and_batch_commit(self):
        client = FakeFirestoreClient()
        records = [{"url": "https://example.test/a", "threat": "malware_download"}]
        result = URLhausThreatStore(client_factory=lambda: client).save_many(records)
        self.assertEqual(result["imported"], 1)
        self.assertEqual(result["duplicates"], 0)
        self.assertEqual(result["alerts_imported"], 1)
        self.assertEqual(len(client.batch_instance.created), 2)
        self.assertTrue(client.batch_instance.created[1][0].id.startswith("alert-"))

    def test_firestore_store_does_not_create_duplicate_threat_or_alert(self):
        record = {"url": "https://example.test/a", "threat": "malware_download"}
        threat_id = URLhausThreatStore.document_id(record)
        client = FakeFirestoreClient({threat_id, URLhausThreatStore.alert_id(threat_id)})
        result = URLhausThreatStore(client_factory=lambda: client).save_many([record])
        self.assertEqual(result["imported"], 0)
        self.assertEqual(result["duplicates"], 1)
        self.assertEqual(result["alerts_imported"], 0)
        self.assertEqual(len(client.batch_instance.created), 0)

    def test_firestore_store_creates_alert_for_existing_threat_without_alert(self):
        record = {"url": "https://example.test/a", "threat": "malware_download", "urlhaus_id": 1}
        threat_id = URLhausThreatStore.document_id(record)
        client = FakeFirestoreClient({threat_id})
        result = URLhausThreatStore(client_factory=lambda: client).save_many([record])
        self.assertEqual(result["imported"], 0)
        self.assertEqual(result["duplicates"], 1)
        self.assertEqual(result["alerts_imported"], 1)
        self.assertEqual(len(client.batch_instance.created), 1)
        self.assertEqual(client.batch_instance.created[0][0].id, URLhausThreatStore.alert_id(threat_id))

    def test_backfill_dry_run_reports_missing_alert_without_writing(self):
        threat_id = "urlhaus-existing"
        threat = {"source": "URLhaus", "category": "Malware", "host": "example.test", "externalId": 1}
        snapshot = FakeSnapshot(threat_id, True, threat)
        client = FakeFirestoreClient(threat_snapshots=[snapshot])
        result = URLhausThreatStore(client_factory=lambda: client).backfill_missing_alerts(dry_run=True)
        self.assertEqual(result["candidates"], 1)
        self.assertEqual(result["missing_alerts"], 1)
        self.assertEqual(result["created"], 0)
        self.assertEqual(len(client.batch_instance.created), 0)

    def test_backfill_apply_creates_idempotent_alert(self):
        threat_id = "urlhaus-existing"
        threat = {"source": "URLhaus", "category": "Malware", "host": "example.test", "externalId": 1}
        snapshot = FakeSnapshot(threat_id, True, threat)
        client = FakeFirestoreClient(threat_snapshots=[snapshot])
        store = URLhausThreatStore(client_factory=lambda: client)
        result = store.backfill_missing_alerts(dry_run=False)
        self.assertEqual(result["created"], 1)
        self.assertEqual(len(client.batch_instance.created), 1)
        client.existing_ids.add(URLhausThreatStore.alert_id(threat_id))
        result = store.backfill_missing_alerts(dry_run=False)
        self.assertEqual(result["missing_alerts"], 0)
        self.assertEqual(result["created"], 0)
        self.assertEqual(len(client.batch_instance.created), 1)

    def test_mark_alert_read_updates_only_requested_alert(self):
        class FakeAlertReference:
            def __init__(self):
                self.updated = None

            def update(self, values):
                self.updated = values

        class FakeAlertCollection:
            def __init__(self, reference):
                self.reference = reference

            def document(self, _alert_id):
                return self.reference

        reference = FakeAlertReference()
        fake_client = type("FakeAlertClient", (), {"collection": lambda self, _name: FakeAlertCollection(reference)})()
        with patch("app.routes.alerts.verify_request_token", return_value={"uid": "test-user"}), patch("app.routes.alerts.get_firestore_client", return_value=fake_client):
            response = create_app().test_client().patch("/api/alerts/alert-urlhaus-test/read", headers={"Authorization": "Bearer test-token"})
        self.assertEqual(response.status_code, 200)
        self.assertTrue(reference.updated["read"])
        self.assertIn("updatedAt", reference.updated)


if __name__ == "__main__":
    unittest.main()

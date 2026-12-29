import unittest
from unittest.mock import patch

from firebase_admin import auth

from app import create_app
from app.config import settings
from app.firebase.admin import FirebaseAuthenticationError, verify_request_token
from app.integrations.urlhaus import URLhausClient, URLhausConfigurationError, URLhausThreatStore, ingest_recent_urlhaus_records
from app.experimental_classification import ExperimentalClassificationService, ExperimentalModelError
from app.experimental_malware import ExperimentalMalwareService, ExperimentalMalwareModelError
from app.emerging_analysis import analyze_emerging_documents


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
    def test_emerging_analysis_rejects_unverified_and_duplicate_records(self):
        records = [{"source": "Manual", "text": "not URLhaus", "externalId": "x", "externalSource": "Manual", "malwareUrl": "https://example.test/a"}]
        result = analyze_emerging_documents(records)
        self.assertEqual(result["analysis_status"], "insufficient_data")
        self.assertEqual(result["excluded_records"]["unverified_source"], 1)

    def test_emerging_analysis_accepts_frontend_prepared_text_field(self):
        records = []
        for index in range(30):
            theme = "powershell downloader" if index < 15 else "javascript exploit"
            records.append({
                "id": f"frontend-{index}",
                "text": f"verified URLhaus {theme} incident{index}",
                "source": "URLhaus",
                "externalSource": "URLhaus",
                "externalId": index,
                "malwareUrl": f"https://example.test/frontend/{index}",
                "observedAt": f"2026-02-{(index % 10) + 1:02d}T00:00:00+00:00",
            })
        result = analyze_emerging_documents(records)
        self.assertEqual(result["analysis_status"], "available")
        self.assertEqual(result["documents_analyzed"], 30)

    def test_emerging_analysis_keeps_summary_threat_and_tags_fields(self):
        records = []
        for index in range(30):
            records.append({
                "id": f"legacy-{index}",
                "source": "URLhaus",
                "externalSource": "URLhaus",
                "externalId": 100 + index,
                "malwareUrl": f"https://example.test/legacy/{index}",
                "summary": f"URLhaus malware incident{index}",
                "threat": "malware_download",
                "tags": ["powershell", "botnet"] if index % 2 else ["javascript", "exploit"],
                "detectionDate": f"2026-03-{(index % 10) + 1:02d}T00:00:00+00:00",
            })
        result = analyze_emerging_documents(records)
        self.assertEqual(result["analysis_status"], "available")
        self.assertEqual(result["documents_analyzed"], 30)

    def test_emerging_analysis_counts_duplicate_descriptions(self):
        records = []
        for index in range(30):
            theme = "powershell downloader" if index < 15 else "javascript exploit"
            records.append({
                "id": f"duplicate-check-{index}",
                "text": "same powershell downloader description" if index in (0, 1) else f"{theme} unique incident{index}",
                "source": "URLhaus",
                "externalSource": "URLhaus",
                "externalId": 200 + index,
                "malwareUrl": f"https://example.test/duplicates/{index}",
            })
        result = analyze_emerging_documents(records)
        self.assertEqual(result["analysis_status"], "insufficient_data")
        self.assertEqual(result["documents_analyzed"], 29)
        self.assertEqual(result["excluded_records"]["duplicate_text"], 1)

    def test_emerging_analysis_runs_lda_and_nmf_on_verified_descriptions(self):
        records = []
        for index in range(30):
            theme = "powershell downloader" if index < 20 else "javascript exploit"
            records.append({
                "id": f"urlhaus-{index}",
                "source": "URLhaus",
                "externalSource": "URLhaus",
                "externalId": index,
                "malwareUrl": f"https://example.test/{index}",
                "summary": f"URLhaus malware download {theme} payload host incident{index}",
                "detectionDate": f"2026-01-{(index % 10) + 1:02d}T00:00:00+00:00",
            })
        result = analyze_emerging_documents(records)
        self.assertEqual(result["analysis_status"], "available")
        self.assertEqual([model["model"] for model in result["models"]], ["LDA", "NMF"])
        self.assertEqual(result["documents_analyzed"], 30)
        for model in result["models"]:
            for topic in model["topics"]:
                self.assertEqual(topic["model"] if "model" in topic else model["model"], model["model"])
                self.assertIsInstance(topic["terms"], list)
        for signal in result["potential_increasing_topics"]:
            self.assertIn(signal["model"], {"LDA", "NMF"})
            self.assertIsInstance(signal["topic_id"], int)
            self.assertIsInstance(signal["terms"], list)
            self.assertEqual(signal["status"], "potential_increase")

    def test_emerging_analysis_route_requires_authentication(self):
        response = create_app().test_client().post("/api/emerging/analyze", json={"documents": []})
        self.assertEqual(response.status_code, 401)

    def test_emerging_analysis_route_accepts_authenticated_documents(self):
        with patch("app.routes.emerging.verify_request_token", return_value={"uid": "test-user"}), patch(
            "app.routes.emerging.analyze_emerging_documents",
            return_value={"analysis_status": "insufficient_data", "documents_analyzed": 0},
        ):
            response = create_app().test_client().post(
                "/api/emerging/analyze",
                json={"documents": []},
                headers={"Authorization": "Bearer test-token"},
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["analysis_status"], "insufficient_data")

    def test_emerging_analysis_route_passes_frontend_prepared_payload_to_analysis(self):
        documents = [{
            "id": f"frontend-route-{index}",
            "text": f"verified URLhaus incident {index}",
            "source": "URLhaus",
            "externalSource": "URLhaus",
            "externalId": index,
            "malwareUrl": f"https://example.test/route/{index}",
            "observedAt": "2026-12-08T00:00:00Z",
        } for index in range(30)]
        with patch("app.routes.emerging.verify_request_token", return_value={"uid": "test-user"}), patch(
            "app.routes.emerging.analyze_emerging_documents",
            return_value={"analysis_status": "available", "documents_analyzed": 30},
        ) as analyze:
            response = create_app().test_client().post(
                "/api/emerging/analyze",
                json={"documents": documents},
                headers={"Authorization": "Bearer test-token"},
            )
        self.assertEqual(response.status_code, 200)
        analyze.assert_called_once_with(documents)

    def test_experimental_malware_detector_maps_background_to_abstain(self):
        class FakePipeline:
            def predict(self, _texts):
                return ["Background"]

            def decision_function(self, _texts):
                return [-0.14]

        service = ExperimentalMalwareService("unused.joblib")
        service._bundle = {"pipeline": FakePipeline(), "labels": ["Malware", "Background"]}
        result = service.classify("ordinary message")
        self.assertEqual(result["category"], "Unknown/Abstain")
        self.assertTrue(result["abstained"])
        self.assertFalse(result["confidence_supported"])

    def test_experimental_malware_detector_rejects_unsupported_label(self):
        class FakePipeline:
            def predict(self, _texts):
                return ["Ransomware"]

            def decision_function(self, _texts):
                return [1.0]

        service = ExperimentalMalwareService("unused.joblib")
        service._bundle = {"pipeline": FakePipeline(), "labels": ["Malware", "Background"]}
        with self.assertRaises(ExperimentalMalwareModelError):
            service.classify("encrypted files")

    def test_experimental_malware_endpoint_requires_authentication_and_rejects_empty(self):
        client = create_app().test_client()
        self.assertEqual(client.post("/api/experimental/malware-classify", json={"text": " "}).status_code, 400)
        self.assertEqual(client.post("/api/experimental/malware-classify", json={"text": "message"}).status_code, 401)

    def test_experimental_classifier_returns_only_supported_categories(self):
        class FakePipeline:
            def predict(self, _texts):
                return ["Phishing"]

            def decision_function(self, _texts):
                return [-0.8]

        service = ExperimentalClassificationService("unused.joblib")
        service._bundle = {"pipeline": FakePipeline(), "labels": ["Phishing", "Spam"]}
        result = service.classify("Your account needs urgent verification")
        self.assertEqual(result["category"], "Phishing")
        self.assertEqual(result["supported_categories"], ["Phishing", "Spam", "Unknown/Abstain"])
        self.assertFalse(result["confidence_supported"])

    def test_experimental_classifier_abstains_on_ambiguous_margin(self):
        class FakePipeline:
            def predict(self, _texts):
                return ["Spam"]

            def decision_function(self, _texts):
                return [0.05]

        service = ExperimentalClassificationService("unused.joblib")
        service._bundle = {"pipeline": FakePipeline(), "labels": ["Phishing", "Spam"]}
        result = service.classify("Hello there")
        self.assertEqual(result["category"], "Unknown/Abstain")
        self.assertTrue(result["abstained"])

    def test_experimental_classifier_rejects_unsupported_category(self):
        class FakePipeline:
            def predict(self, _texts):
                return ["Malware"]

        service = ExperimentalClassificationService("unused.joblib")
        service._bundle = {"pipeline": FakePipeline(), "labels": ["Phishing", "Spam"]}
        with self.assertRaises(ExperimentalModelError):
            service.classify("encoded payload execution")

    def test_experimental_endpoint_accepts_phishing_and_does_not_persist(self):
        with patch("app.routes.experimental_classification.verify_request_token", return_value={"uid": "test-user"}), patch(
            "app.routes.experimental_classification.ExperimentalClassificationService.classify",
            return_value={
                "category": "Spam",
                "model_name": "Experimental Phishing-Spam TF-IDF LinearSVC",
                "supported_categories": ["Phishing", "Spam"],
                "confidence_supported": False,
                "experimental": True,
            },
        ):
            response = create_app().test_client().post(
                "/api/experimental/classify",
                json={"text": "limited time offer"},
                headers={"Authorization": "Bearer test-token"},
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["category"], "Spam")
        self.assertTrue(response.get_json()["experimental"])
        self.assertNotIn("stored", response.get_json())

    def test_experimental_endpoint_rejects_empty_and_oversized_text(self):
        client = create_app().test_client()
        empty = client.post("/api/experimental/classify", json={"text": "  "})
        self.assertEqual(empty.status_code, 400)
        invalid_json_shape = client.post("/api/experimental/classify", json=["message"])
        self.assertEqual(invalid_json_shape.status_code, 400)
        with patch.object(settings, "CLASSIFICATION_MAX_TEXT_LENGTH", 4):
            oversized = client.post("/api/experimental/classify", json={"text": "12345"})
        self.assertEqual(oversized.status_code, 400)

    def test_experimental_endpoint_handles_missing_model(self):
        with patch("app.routes.experimental_classification.verify_request_token", return_value={"uid": "test-user"}), patch(
            "app.routes.experimental_classification.ExperimentalClassificationService.classify",
            side_effect=FileNotFoundError("missing experimental artifact"),
        ):
            response = create_app().test_client().post(
                "/api/experimental/classify",
                json={"text": "message"},
                headers={"Authorization": "Bearer test-token"},
            )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json()["model_status"], "not_available")

    def test_experimental_endpoint_requires_authentication(self):
        response = create_app().test_client().post("/api/experimental/classify", json={"text": "message"})
        self.assertEqual(response.status_code, 401)

    def test_health_reports_model_statuses_and_returns_success(self):
        response = create_app().test_client().get("/api/health")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertIn("experimental_models", payload)
        self.assertIn("Ransomware", payload["category_models"])

    def test_malware_endpoint_uses_malware_service(self):
        with patch("app.routes.experimental_classification.verify_request_token", return_value={"uid": "test-user"}), patch(
            "app.routes.experimental_classification.ExperimentalMalwareService.classify",
            return_value={"category": "Malware", "experimental": True, "confidence_supported": False},
        ) as classify:
            response = create_app().test_client().post(
                "/api/experimental/malware-classify",
                json={"text": "encoded payload execution"},
                headers={"Authorization": "Bearer test-token"},
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["category"], "Malware")
        classify.assert_called_once_with("encoded payload execution")

    def test_experimental_endpoints_share_authenticated_route_policy(self):
        with patch("app.routes.experimental_classification.verify_request_token", return_value={"uid": "test-user"}), patch(
            "app.routes.experimental_classification.ExperimentalClassificationService.classify",
            return_value={"category": "Phishing", "experimental": True},
        ), patch(
            "app.routes.experimental_classification.ExperimentalMalwareService.classify",
            return_value={"category": "Malware", "experimental": True},
        ):
            client = create_app().test_client()
            phishing_spam = client.post(
                "/api/experimental/classify",
                json={"text": "urgent account verification"},
                headers={"Authorization": "Bearer test-token"},
            )
            malware = client.post(
                "/api/experimental/malware-classify",
                json={"text": "encoded payload execution"},
                headers={"Authorization": "Bearer test-token"},
            )

        self.assertEqual(phishing_spam.status_code, 200)
        self.assertEqual(malware.status_code, 200)
        self.assertEqual(malware.get_json()["category"], "Malware")

        unauthenticated = create_app().test_client().post(
            "/api/experimental/malware-classify",
            json={"text": "encoded payload execution"},
        )
        self.assertEqual(unauthenticated.status_code, 401)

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

    def test_alert_identity_is_stable_for_source_and_external_threat_id(self):
        first = {"url": "https://one.example/a", "urlhaus_id": 77, "threat": "malware_download"}
        second = {"url": "https://two.example/b", "urlhaus_id": 77, "threat": "malware_download"}
        self.assertEqual(URLhausThreatStore.alert_id("threat-a", first), URLhausThreatStore.alert_id("threat-b", second))
        document = URLhausThreatStore._alert_document(first, "threat-a")
        self.assertEqual(document["severity"], "Unknown")
        self.assertEqual(document["priority"], "Unknown")

    def test_firestore_store_creates_alert_for_existing_threat_without_alert(self):
        record = {"url": "https://example.test/a", "threat": "malware_download", "urlhaus_id": 1}
        threat_id = URLhausThreatStore.document_id(record)
        client = FakeFirestoreClient({threat_id})
        result = URLhausThreatStore(client_factory=lambda: client).save_many([record])
        self.assertEqual(result["imported"], 0)
        self.assertEqual(result["duplicates"], 1)
        self.assertEqual(result["alerts_imported"], 1)
        self.assertEqual(len(client.batch_instance.created), 1)
        self.assertEqual(client.batch_instance.created[0][0].id, URLhausThreatStore.alert_id(threat_id, record))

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

    def test_save_threat_note_updates_existing_authenticated_threat(self):
        class FakeThreatReference:
            def __init__(self):
                self.updated = None

            def get(self):
                return FakeSnapshot("threat-note", True, {"source": "URLhaus"})

            def update(self, values):
                self.updated = values

        reference = FakeThreatReference()
        fake_client = type(
            "FakeThreatClient",
            (),
            {"collection": lambda self, _name: type("FakeThreatCollection", (), {"document": lambda self, _id: reference})()},
        )()
        with patch("app.routes.alerts.verify_request_token", return_value={"uid": "test-user"}), patch("app.routes.alerts.get_firestore_client", return_value=fake_client):
            response = create_app().test_client().patch(
                "/api/threats/threat-note/note",
                json={"note": "Follow up with the source owner."},
                headers={"Authorization": "Bearer test-token"},
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["threat_id"], "threat-note")
        self.assertEqual(reference.updated["analystNote"], "Follow up with the source owner.")
        self.assertIn("analystNoteUpdatedAt", reference.updated)


if __name__ == "__main__":
    unittest.main()

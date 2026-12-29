"""Authenticated ingestion for reported victim claims from Ransomware.live."""

from datetime import datetime, timezone
import hashlib
import json
import logging

import certifi
import requests
from firebase_admin import firestore
from google.api_core.exceptions import AlreadyExists, ResourceExhausted

from app.config import settings
from app.firebase.admin import get_firestore_client


logger = logging.getLogger(__name__)
RANSOMWARE_LIVE_SOURCE = "Ransomware.live"
RANSOMWARE_LIVE_FEED = "/v2/recentvictims"


class RansomwareLiveConfigurationError(RuntimeError):
    pass


class RansomwareLiveAPIError(RuntimeError):
    pass


class RansomwareLiveIngestionError(RuntimeError):
    def __init__(self, message, status="write_failed"):
        super().__init__(message)
        self.status = status


def _safe_error_details(error):
    detail = str(error).replace(settings.RANSOMWARE_LIVE_API_URL, "[feed-url]")
    if settings.FIREBASE_PROJECT_ID:
        detail = detail.replace(settings.FIREBASE_PROJECT_ID, "[firebase-project]")
    return f"{type(error).__name__}: {detail[:300]}"


def _text(value, maximum=4000):
    if value is None or isinstance(value, (dict, list, tuple, set)):
        return ""
    value = str(value).strip()
    return value[:maximum] if value else ""


def parse_recent_victims(payload):
    """Normalize the documented recentvictims array without visiting victim sites."""
    if not isinstance(payload, list):
        raise RansomwareLiveAPIError("Ransomware.live returned an unexpected response shape.")
    records = []
    skipped = 0
    for item in payload:
        if not isinstance(item, dict):
            skipped += 1
            continue
        victim = _text(item.get("victim"), 500)
        group = _text(item.get("group"), 200)
        attackdate = _text(item.get("attackdate"), 80)
        country = _text(item.get("country"), 120)
        if not victim or not group or not attackdate:
            skipped += 1
            continue
        records.append({
            "victim": victim,
            "group": group,
            "attackdate": attackdate,
            "country": country,
            "metadata": {key: value for key, value in item.items() if isinstance(key, str) and _json_safe(value)},
        })
    return {"fetched": len(payload), "valid": len(records), "skipped": skipped, "records": records}


def _json_safe(value):
    try:
        json.dumps(value)
        return True
    except (TypeError, ValueError):
        return False


class RansomwareLiveClient:
    def __init__(self, session=None):
        self.session = session or requests.Session()
        if session is None:
            self.session.trust_env = False

    def fetch_recent_victims(self):
        endpoint = settings.RANSOMWARE_LIVE_API_URL.strip()
        if not endpoint:
            raise RansomwareLiveConfigurationError("Ransomware.live ingestion is not configured.")
        try:
            response = self.session.get(
                endpoint,
                headers={"Accept": "application/json", "User-Agent": "CyberGuard/1.0 Ransomware.live importer"},
                timeout=settings.RANSOMWARE_LIVE_TIMEOUT_SECONDS,
                verify=certifi.where(),
            )
            response.raise_for_status()
            payload = response.json()
            return parse_recent_victims(payload)
        except requests.Timeout as error:
            raise RansomwareLiveAPIError("Ransomware.live request timed out.") from error
        except requests.RequestException as error:
            raise RansomwareLiveAPIError("Ransomware.live is unavailable.") from error
        except ValueError as error:
            raise RansomwareLiveAPIError("Ransomware.live returned invalid JSON.") from error


class RansomwareLiveThreatStore:
    def __init__(self, client_factory=get_firestore_client):
        self.client_factory = client_factory

    @staticmethod
    def document_id(record):
        identity = "|".join(record[key].casefold() for key in ("victim", "group", "attackdate", "country"))
        return f"ransomware-live-{hashlib.sha256(identity.encode('utf-8')).hexdigest()}"

    @staticmethod
    def _document(record, ingested_at):
        document_id = RansomwareLiveThreatStore.document_id(record)
        return {
            "summary": f"Reported ransomware victim claim: {record['victim']} ({record['group']})"[:4000],
            "text": f"reported ransomware victim {record['victim']} group {record['group']} country {record['country']}"[:4000],
            "category": "Ransomware", "predictedCategory": "Ransomware",
            "source": RANSOMWARE_LIVE_SOURCE, "externalSource": RANSOMWARE_LIVE_SOURCE,
            "externalId": document_id.removeprefix("ransomware-live-"),
            "sourceFeed": RANSOMWARE_LIVE_FEED, "victim": record["victim"], "group": record["group"],
            "attackDate": record["attackdate"], "country": record["country"],
            "status": "Reported victim claim", "claimStatus": "Reported, not independently verified",
            "classifier": "ransomware-live-recentvictims", "metadata": record["metadata"],
            "detectionDate": record["attackdate"], "detectedAt": ingested_at, "ingestedAt": ingested_at,
            "createdAt": firestore.SERVER_TIMESTAMP, "updatedAt": firestore.SERVER_TIMESTAMP,
            "tags": ["ransomware", "reported-victim-claim"],
        }

    def save_many(self, records, ingested_at=None):
        if not records:
            return {"imported": 0, "duplicates": 0, "failed": 0}
        ingested_at = ingested_at or datetime.now(timezone.utc)
        try:
            client = self.client_factory()
            unique = {self.document_id(record): record for record in records}
            references = {doc_id: client.collection("threats").document(doc_id) for doc_id in unique}
            existing = set()
            batch_size = max(settings.FIRESTORE_BATCH_SIZE, 1)
            for offset in range(0, len(references), batch_size):
                snapshots = client.get_all(list(references.values())[offset:offset + batch_size], timeout=settings.FIRESTORE_READ_TIMEOUT_SECONDS)
                existing.update(snapshot.id for snapshot in snapshots if snapshot.exists)
            pending = [(doc_id, record) for doc_id, record in unique.items() if doc_id not in existing]
            for offset in range(0, len(pending), batch_size):
                batch = client.batch()
                for doc_id, record in pending[offset:offset + batch_size]:
                    batch.create(references[doc_id], self._document(record, ingested_at))
                batch.commit(timeout=settings.FIRESTORE_WRITE_TIMEOUT_SECONDS)
            return {"imported": len(pending), "duplicates": len(records) - len(pending), "failed": 0}
        except AlreadyExists as error:
            logger.warning("Ransomware.live duplicate write details=%s", _safe_error_details(error))
            raise RansomwareLiveIngestionError("A Ransomware.live record already exists; retry safely.") from error
        except ResourceExhausted as error:
            logger.error("Ransomware.live Firestore resource exhaustion details=%s", _safe_error_details(error))
            raise RansomwareLiveIngestionError("Firestore rejected the Ransomware.live operation because a resource or quota was exhausted.", "resource_exhausted") from error
        except Exception as error:
            logger.exception("Ransomware.live Firestore operation failed details=%s", _safe_error_details(error))
            raise RansomwareLiveIngestionError("Firestore could not complete the Ransomware.live operation.") from error


def ingest_ransomware_live(client=None, store=None):
    parsed = (client or RansomwareLiveClient()).fetch_recent_victims()
    limit = max(1, min(settings.RANSOMWARE_LIVE_MAX_RECORDS_PER_FETCH, 100))
    selected = parsed["records"][:limit]
    result = (store or RansomwareLiveThreatStore()).save_many(selected)
    return {
        "source": RANSOMWARE_LIVE_SOURCE, "feed": RANSOMWARE_LIVE_FEED,
        "fetched": parsed["fetched"], "valid": parsed["valid"], "processed": len(selected),
        "imported": result["imported"], "duplicates": result["duplicates"],
        "skipped": parsed["skipped"], "failed": result["failed"],
    }

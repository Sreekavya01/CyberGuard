"""Authenticated ingestion for ThreatFox botnet command-and-control IOCs."""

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
THREATFOX_SOURCE = "ThreatFox"
THREATFOX_FEED = "get_iocs days=1"
BOTNET_THREAT_TYPE = "botnet_cc"
THREATFOX_CURSOR_COLLECTION = "ingestion_state"
THREATFOX_CURSOR_DOCUMENT = "threatfox"


class ThreatFoxConfigurationError(RuntimeError):
    pass


class ThreatFoxAPIError(RuntimeError):
    pass


class ThreatFoxIngestionError(RuntimeError):
    def __init__(self, message, status="write_failed"):
        super().__init__(message)
        self.status = status


def _safe_error_details(error):
    detail = str(error).replace(settings.ABUSECH_AUTH_KEY, "[redacted]")
    detail = detail.replace(settings.THREATFOX_API_URL, "[feed-url]")
    if settings.FIREBASE_PROJECT_ID:
        detail = detail.replace(settings.FIREBASE_PROJECT_ID, "[firebase-project]")
    return f"{type(error).__name__}: {detail[:300]}"


def _text(value, maximum=4000):
    if value is None or isinstance(value, (dict, list, tuple, set)):
        return ""
    value = str(value).strip()
    return value[:maximum] if value else ""


def _safe_confidence(value):
    try:
        confidence = int(value)
    except (TypeError, ValueError):
        return None
    return confidence if 0 <= confidence <= 100 else None


def _safe_tags(value):
    if value is None:
        return []
    if isinstance(value, str):
        return [value.strip()[:200]] if value.strip() else []
    if not isinstance(value, list):
        return []
    return [_text(tag, 200) for tag in value if _text(tag, 200)][:50]


def _json_safe(value):
    try:
        json.dumps(value)
        return True
    except (TypeError, ValueError):
        return False


def parse_get_iocs_response(payload):
    """Keep only well-formed ThreatFox botnet_cc rows; never open IOC values."""
    if not isinstance(payload, dict):
        raise ThreatFoxAPIError("ThreatFox returned an unexpected response shape.")
    query_status = payload.get("query_status")
    if query_status == "no_result":
        return {"fetched": 0, "valid": 0, "processed": 0, "skipped": 0, "records": []}
    if query_status != "ok" or not isinstance(payload.get("data"), list):
        raise ThreatFoxAPIError("ThreatFox returned an invalid get_iocs response.")

    records = []
    skipped = 0
    seen = set()
    for item in payload["data"]:
        if not isinstance(item, dict) or item.get("threat_type") != BOTNET_THREAT_TYPE:
            skipped += 1
            continue
        threatfox_id = _text(item.get("id"), 200)
        ioc = _text(item.get("ioc"), 4000)
        ioc_type = _text(item.get("ioc_type"), 200)
        if not threatfox_id or not ioc or not ioc_type:
            skipped += 1
            continue
        identity = threatfox_id.casefold()
        if identity in seen:
            skipped += 1
            continue
        seen.add(identity)
        records.append({
            "threatfox_id": threatfox_id,
            "ioc": ioc,
            "ioc_type": ioc_type,
            "threat_type": BOTNET_THREAT_TYPE,
            "malware": _text(item.get("malware"), 300),
            "malware_printable": _text(item.get("malware_printable"), 300),
            "confidence_level": _safe_confidence(item.get("confidence_level")),
            "first_seen": _text(item.get("first_seen"), 80),
            "last_seen": _text(item.get("last_seen"), 80),
            "reporter": _text(item.get("reporter"), 300),
            "tags": _safe_tags(item.get("tags")),
            "reference": _text(item.get("reference"), 2000),
            "metadata": {key: value for key, value in item.items() if isinstance(key, str) and _json_safe(value)},
        })
    return {
        "fetched": len(payload["data"]),
        "valid": len(records),
        "processed": len(records),
        "skipped": skipped,
        "records": records,
    }


class ThreatFoxClient:
    def __init__(self, session=None):
        self.session = session or requests.Session()
        if session is None:
            self.session.trust_env = False

    def fetch_recent_iocs(self):
        auth_key = settings.ABUSECH_AUTH_KEY.strip()
        endpoint = settings.THREATFOX_API_URL.strip()
        if not auth_key:
            raise ThreatFoxConfigurationError("ThreatFox ingestion is not configured. Set ABUSECH_AUTH_KEY in backend/.env.")
        if not endpoint:
            raise ThreatFoxConfigurationError("ThreatFox ingestion endpoint is not configured.")
        try:
            response = self.session.post(
                endpoint,
                headers={"Accept": "application/json", "Content-Type": "application/json", "Auth-Key": auth_key, "User-Agent": "CyberGuard/1.0 ThreatFox importer"},
                json={"query": "get_iocs", "days": 1},
                timeout=settings.THREATFOX_TIMEOUT_SECONDS,
                verify=certifi.where(),
            )
            response.raise_for_status()
            return parse_get_iocs_response(response.json())
        except requests.Timeout as error:
            raise ThreatFoxAPIError("ThreatFox request timed out.") from error
        except requests.RequestException as error:
            raise ThreatFoxAPIError("ThreatFox is unavailable.") from error
        except ValueError as error:
            raise ThreatFoxAPIError("ThreatFox returned invalid JSON.") from error


class ThreatFoxStore:
    def __init__(self, client_factory=get_firestore_client):
        self.client_factory = client_factory

    def load_cursor(self):
        try:
            snapshot = self.client_factory().collection(THREATFOX_CURSOR_COLLECTION).document(THREATFOX_CURSOR_DOCUMENT).get()
            if not snapshot.exists:
                return {"processed_ids": []}
            data = snapshot.to_dict() or {}
            processed_ids = data.get("processed_ids", [])
            if not isinstance(processed_ids, list):
                return {"processed_ids": []}
            return {"processed_ids": [str(value).casefold() for value in processed_ids if value]}
        except Exception as error:
            logger.exception("ThreatFox cursor read failed details=%s", _safe_error_details(error))
            raise ThreatFoxIngestionError("Firestore could not read the ThreatFox ingestion cursor.", "cursor_read_failed") from error

    def save_cursor(self, cursor):
        try:
            reference = self.client_factory().collection(THREATFOX_CURSOR_COLLECTION).document(THREATFOX_CURSOR_DOCUMENT)
            reference.set({
                "source": THREATFOX_SOURCE,
                "feed": THREATFOX_FEED,
                "processed_ids": sorted(set(cursor.get("processed_ids", []))),
                "processed_total": int(cursor.get("processed_total", 0)),
                "last_processed_id": cursor.get("last_processed_id"),
                "updatedAt": firestore.SERVER_TIMESTAMP,
            }, merge=True)
        except Exception as error:
            logger.exception("ThreatFox cursor write failed details=%s", _safe_error_details(error))
            raise ThreatFoxIngestionError("Firestore could not save the ThreatFox ingestion cursor.", "cursor_write_failed") from error

    def select_unprocessed(self, records, processed_ids, limit):
        """Find the next batch while bootstrapping from already stored ThreatFox documents."""
        try:
            client = self.client_factory()
            processed_ids = {str(value).casefold() for value in processed_ids}
            candidates = [
                record for record in records
                if record["threatfox_id"].casefold() not in processed_ids
            ]
            existing_ids = set()
            selected = []
            batch_size = max(settings.FIRESTORE_BATCH_SIZE, 1)
            for offset in range(0, len(candidates), batch_size):
                chunk = candidates[offset:offset + batch_size]
                references = {
                    self.document_id(record): (record, client.collection("threats").document(self.document_id(record)))
                    for record in chunk
                }
                snapshots = client.get_all(
                    [reference for _, reference in references.values()],
                    timeout=settings.FIRESTORE_READ_TIMEOUT_SECONDS,
                )
                existing_document_ids = {snapshot.id for snapshot in snapshots if snapshot.exists}
                for document_id, (record, _) in references.items():
                    if document_id in existing_document_ids:
                        existing_ids.add(record["threatfox_id"].casefold())
                    elif len(selected) < limit:
                        selected.append(record)
                if len(selected) >= limit:
                    break
            return selected, existing_ids
        except Exception as error:
            logger.exception("ThreatFox candidate selection failed details=%s", _safe_error_details(error))
            raise ThreatFoxIngestionError("Firestore could not select the next ThreatFox batch.", "cursor_read_failed") from error

    @staticmethod
    def document_id(record):
        identity = record.get("threatfox_id") or f"{record['ioc']}|{record.get('first_seen', '')}"
        return f"threatfox-{hashlib.sha256(identity.casefold().encode('utf-8')).hexdigest()}"

    @staticmethod
    def _document(record, ingested_at):
        summary = f"ThreatFox botnet command-and-control IOC: {record['ioc']}"[:4000]
        text = f"botnet command and control {record['ioc']} {record['malware_printable'] or record['malware']}"[:4000]
        return {
            "summary": summary, "text": text, "category": "Botnets", "predictedCategory": "Botnets",
            "source": THREATFOX_SOURCE, "externalSource": THREATFOX_SOURCE,
            "externalId": record["threatfox_id"], "threatfoxId": record["threatfox_id"],
            "ioc": record["ioc"], "iocType": record["ioc_type"], "threatType": record["threat_type"],
            "malware": record["malware"], "malwarePrintable": record["malware_printable"],
            "confidenceLevel": record["confidence_level"], "firstSeen": record["first_seen"],
            "lastSeen": record["last_seen"], "reporter": record["reporter"], "tags": record["tags"],
            "reference": record["reference"], "sourceFeed": THREATFOX_FEED,
            "status": "Community IOC", "classifier": "threatfox-community-api", "metadata": record["metadata"],
            "detectionDate": record["first_seen"] or ingested_at, "detectedAt": ingested_at,
            "ingestedAt": ingested_at, "createdAt": firestore.SERVER_TIMESTAMP, "updatedAt": firestore.SERVER_TIMESTAMP,
        }

    def save_many(self, records, ingested_at=None):
        if not records:
            return {"imported": 0, "duplicates": 0, "failed": 0}
        ingested_at = ingested_at or datetime.now(timezone.utc)
        try:
            client = self.client_factory()
            unique = {}
            duplicate_count = 0
            for record in records:
                document_id = self.document_id(record)
                if document_id in unique:
                    duplicate_count += 1
                else:
                    unique[document_id] = record
            references = {doc_id: client.collection("threats").document(doc_id) for doc_id in unique}
            existing = set()
            batch_size = max(settings.FIRESTORE_BATCH_SIZE, 1)
            references_list = list(references.values())
            for offset in range(0, len(references_list), batch_size):
                snapshots = client.get_all(references_list[offset:offset + batch_size], timeout=settings.FIRESTORE_READ_TIMEOUT_SECONDS)
                existing.update(snapshot.id for snapshot in snapshots if snapshot.exists)
            pending = [(doc_id, record) for doc_id, record in unique.items() if doc_id not in existing]
            for offset in range(0, len(pending), batch_size):
                batch = client.batch()
                for doc_id, record in pending[offset:offset + batch_size]:
                    batch.create(references[doc_id], self._document(record, ingested_at))
                batch.commit(timeout=settings.FIRESTORE_WRITE_TIMEOUT_SECONDS)
            return {"imported": len(pending), "duplicates": duplicate_count + len(existing), "failed": 0}
        except AlreadyExists as error:
            logger.warning("ThreatFox duplicate write details=%s", _safe_error_details(error))
            raise ThreatFoxIngestionError("A ThreatFox record already exists; retry safely.") from error
        except ResourceExhausted as error:
            logger.error("ThreatFox Firestore resource exhaustion details=%s", _safe_error_details(error))
            raise ThreatFoxIngestionError("Firestore rejected the ThreatFox operation because a resource or quota was exhausted.", "resource_exhausted") from error
        except Exception as error:
            logger.exception("ThreatFox Firestore operation failed details=%s", _safe_error_details(error))
            raise ThreatFoxIngestionError("Firestore could not complete the ThreatFox operation.") from error


def ingest_threatfox(client=None, store=None):
    parsed = (client or ThreatFoxClient()).fetch_recent_iocs()
    limit = max(1, min(settings.THREATFOX_MAX_RECORDS_PER_FETCH, 1000))
    store = store or ThreatFoxStore()
    cursor = store.load_cursor()
    processed_ids = set(cursor.get("processed_ids", []))
    eligible_records = parsed["records"]
    selected, existing_ids = store.select_unprocessed(eligible_records, processed_ids, limit)
    known_processed_ids = processed_ids | existing_ids
    result = store.save_many(selected)
    selected_ids = {record["threatfox_id"].casefold() for record in selected}
    updated_processed_ids = known_processed_ids | selected_ids
    store.save_cursor({
        "processed_ids": updated_processed_ids,
        "processed_total": len(updated_processed_ids),
        "last_processed_id": selected[-1]["threatfox_id"] if selected else cursor.get("last_processed_id"),
    })
    remaining = sum(record["threatfox_id"].casefold() not in updated_processed_ids for record in eligible_records)
    return {
        "source": THREATFOX_SOURCE, "feed": THREATFOX_FEED, "fetched": parsed["fetched"],
        "valid": parsed["valid"], "eligible": len(eligible_records), "processed": len(selected),
        "processed_total": sum(record["threatfox_id"].casefold() in updated_processed_ids for record in eligible_records),
        "remaining": remaining, "has_more": remaining > 0, "imported": result["imported"],
        "duplicates": result["duplicates"] + len(existing_ids), "skipped": parsed["skipped"], "failed": result["failed"],
    }

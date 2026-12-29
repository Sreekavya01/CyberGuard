"""Authenticated URLhaus ingestion for real malware-distribution URLs."""

import hashlib
import json
import logging
import time
from datetime import datetime, timezone

import certifi
import requests
from firebase_admin import firestore
from google.api_core.exceptions import AlreadyExists

from app.config import settings
from app.firebase.admin import get_firestore_client


logger = logging.getLogger(__name__)


class URLhausConfigurationError(RuntimeError):
    """Raised when URLhaus credentials or settings are unavailable."""


class URLhausAPIError(RuntimeError):
    """Raised when the URLhaus feed cannot be fetched or parsed."""


class URLhausOperationTimeout(RuntimeError):
    """Raised when the complete URLhaus operation exceeds its deadline."""


class FirestoreIngestionError(RuntimeError):
    """Raised when Firestore cannot confirm the ingestion result."""


def _safe_exception_chain(error):
    """Return bounded exception diagnostics without credentials or request bodies."""
    chain = []
    current = error
    while current is not None and len(chain) < 3:
        detail = str(current).replace(settings.ABUSECH_AUTH_KEY, "[redacted]")
        chain.append(f"{type(current).__name__}: {detail[:240]}")
        current = current.__cause__ or current.__context__
    return " <- ".join(chain)


def _safe_response_detail(payload):
    try:
        body = json.loads(payload.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError, AttributeError):
        return {"format": "non-json", "body_bytes": len(payload or b"")}
    if not isinstance(body, dict):
        return {"format": "json", "root_type": type(body).__name__}
    return {"format": "json", "query_status": body.get("query_status"), "url_count": len(body.get("urls", [])) if isinstance(body.get("urls"), list) else None}


def _parse_date(value):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().removesuffix(" UTC").replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.replace(tzinfo=parsed.tzinfo or timezone.utc)


def _safe_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _remaining_timeout(deadline, configured):
    if deadline is None:
        return configured
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise URLhausOperationTimeout("URLhaus ingestion exceeded its overall timeout.")
    return max(0.1, min(configured, remaining))


class URLhausClient:
    """Download the official URLhaus recent JSON response safely."""

    def __init__(self, session=None):
        self.session = session or requests.Session()
        if session is None:
            # The local proxy inherited by this process is unavailable. Keep
            # proxy use opt-in for URLhaus only; TLS verification remains
            # explicit through certifi in fetch_recent().
            self.session.trust_env = settings.URLHAUS_USE_PROXY

    def fetch_recent(self, limit=None, deadline=None):
        auth_key = settings.ABUSECH_AUTH_KEY.strip()
        if not auth_key:
            raise URLhausConfigurationError("URLhaus ingestion is not configured. Set ABUSECH_AUTH_KEY in backend/.env.")

        limit = min(max(limit or settings.URLHAUS_MAX_RECORDS, 1), 1000)
        endpoint = settings.URLHAUS_API_URL.format(limit=limit)
        request_timeout = (_remaining_timeout(deadline, settings.URLHAUS_CONNECT_TIMEOUT_SECONDS), _remaining_timeout(deadline, settings.URLHAUS_READ_TIMEOUT_SECONDS))
        try:
            response = self.session.get(
                endpoint,
                headers={"Accept": "application/json", "Auth-Key": auth_key, "User-Agent": "CyberGuard/1.0 URLhaus importer"},
                timeout=request_timeout,
                verify=certifi.where(),
            )
            payload = response.content
            logger.info("URLhaus response status=%s content_type=%s details=%s", response.status_code, response.headers.get("Content-Type", "unknown"), _safe_response_detail(payload))
        except requests.Timeout as error:
            logger.warning("URLhaus timeout error_type=%s", type(error).__name__)
            raise URLhausAPIError("URLhaus request timed out. Try again later.") from error
        except requests.RequestException as error:
            logger.warning("URLhaus transport failure error_type=%s reason=%s", type(error).__name__, str(error)[:160])
            raise URLhausAPIError("URLhaus could not be reached. Check network connectivity.") from error

        if not response.ok:
            logger.warning("URLhaus HTTP failure status=%s details=%s", response.status_code, _safe_response_detail(payload))
            raise URLhausAPIError(f"URLhaus returned HTTP {response.status_code}.")

        try:
            body = response.json()
            if not isinstance(body, dict):
                raise ValueError("URLhaus response root was not an object.")
            query_status = body.get("query_status")
            if query_status == "no_results":
                return []
            if query_status != "ok" or not isinstance(body.get("urls"), list):
                raise ValueError(f"URLhaus query status was {query_status or 'missing'}.")
            records = []
            for row in body["urls"]:
                url = (row.get("url") or "").strip()
                threat = (row.get("threat") or "").strip()
                if not url or threat != "malware_download":
                    continue
                records.append({
                    "urlhaus_id": _safe_int(row.get("id")),
                    "url": url,
                    "url_status": (row.get("url_status") or "").strip() or None,
                    "date_added": _parse_date(row.get("date_added") or row.get("dateadded")),
                    "last_online": _parse_date(row.get("last_online")),
                    "threat": threat,
                    "tags": row.get("tags") or None,
                    "urlhaus_link": (row.get("urlhaus_reference") or row.get("urlhaus_link") or "").strip() or None,
                    "host": (row.get("host") or "").strip() or None,
                    "reporter": (row.get("reporter") or "").strip() or None,
                })
                if len(records) >= limit:
                    break
        except (ValueError, TypeError, json.JSONDecodeError) as error:
            logger.warning("URLhaus response validation failure error_type=%s detail=%s", type(error).__name__, str(error)[:160])
            raise URLhausAPIError("URLhaus returned an invalid recent JSON response.") from error
        return records


class URLhausThreatStore:
    """Persist URLhaus records with one read and chunked trusted writes."""

    def __init__(self, client_factory=get_firestore_client):
        self.client_factory = client_factory

    @staticmethod
    def document_id(record):
        identity = str(record.get("urlhaus_id") or record["url"]).casefold()
        return f"urlhaus-{hashlib.sha256(identity.encode('utf-8')).hexdigest()}"

    @staticmethod
    def legacy_alert_id(document_id):
        return f"alert-{document_id}"

    @staticmethod
    def alert_id(document_id, record=None):
        """Return an alert ID stable across threat-document reimports.

        Existing callers without a source record retain the legacy ID so
        migrations and duplicate checks remain backwards compatible.
        """
        if not record:
            return URLhausThreatStore.legacy_alert_id(document_id)
        external_id = record.get("urlhaus_id") or record.get("externalId")
        identity = f"urlhaus:{external_id}" if external_id not in (None, "") else f"urlhaus:url:{record['url']}"
        return f"alert-{hashlib.sha256(str(identity).casefold().encode('utf-8')).hexdigest()}"

    @staticmethod
    def _document(record):
        detection_timestamp = record.get("date_added") or datetime.now(timezone.utc)
        url_status = record.get("url_status") or "unknown"
        return {
            "summary": f"URLhaus malware-distribution URL: {record['url']}"[:4000],
            "category": "Malware", "predictedCategory": "Malware", "source": "URLhaus",
            "detectionDate": detection_timestamp,
            "detectedAt": detection_timestamp,
            "createdAt": firestore.SERVER_TIMESTAMP, "updatedAt": firestore.SERVER_TIMESTAMP,
            "status": "Active" if url_status == "online" else "New",
            "classifier": "urlhaus-community-api", "externalSource": "URLhaus",
            "externalId": record.get("urlhaus_id"), "malwareUrl": record["url"],
            "host": record.get("host"), "urlStatus": url_status, "threat": record["threat"],
            "tags": record.get("tags"), "urlhausLink": record.get("urlhaus_link"),
            "reporter": record.get("reporter"), "lastOnline": record.get("last_online"),
        }

    @staticmethod
    def _alert_document(record, threat_document_id):
        severity = record.get("severity") or "Unknown"
        return {
            "title": "New URLhaus malware URL observed",
            "detail": f"URLhaus observed a malware-distribution URL on {record.get('host') or record['url']}",
            "priority": severity,
            "severity": severity,
            "read": False,
            "source": "URLhaus",
            "category": "Malware",
            "threatId": threat_document_id,
            "externalId": record.get("urlhaus_id"),
            "createdAt": firestore.SERVER_TIMESTAMP,
            "updatedAt": firestore.SERVER_TIMESTAMP,
        }

    @staticmethod
    def _alert_document_from_threat(threat_document_id, threat):
        """Build the existing alert schema from an already stored URLhaus threat."""
        host = threat.get("host") or threat.get("malwareUrl") or "the stored URLhaus record"
        severity = threat.get("severity") or threat.get("priority") or "Unknown"
        return {
            "title": "New URLhaus malware URL observed",
            "detail": f"URLhaus observed a malware-distribution URL on {host}",
            "priority": severity,
            "severity": severity,
            "read": False,
            "source": "URLhaus",
            "category": threat.get("category") or "Malware",
            "threatId": threat_document_id,
            "externalId": threat.get("externalId"),
            "createdAt": firestore.SERVER_TIMESTAMP,
            "updatedAt": firestore.SERVER_TIMESTAMP,
        }

    def save_many(self, records, deadline=None):
        started = time.monotonic()
        if not records:
            return {"imported": 0, "duplicates": 0, "firestore_read_seconds": 0.0, "firestore_write_seconds": 0.0}

        try:
            client = self.client_factory()
        except Exception as error:
            logger.warning("Firestore client initialization failed details=%s", _safe_exception_chain(error))
            raise FirestoreIngestionError("Firestore authentication failed before URLhaus writes were attempted.") from error
        unique = {}
        duplicate_count = 0
        for record in records:
            document_id = self.document_id(record)
            if document_id in unique:
                duplicate_count += 1
            else:
                unique[document_id] = record

        references = {document_id: client.collection("threats").document(document_id) for document_id in unique}
        alert_references = {document_id: client.collection("alerts").document(self.alert_id(document_id, record)) for document_id, record in unique.items()}
        legacy_alert_references = {document_id: client.collection("alerts").document(self.legacy_alert_id(document_id)) for document_id in unique}
        read_started = time.monotonic()
        try:
            requested_references = list(references.values()) + list(alert_references.values()) + list(legacy_alert_references.values())
            snapshots = client.get_all(requested_references, timeout=_remaining_timeout(deadline, settings.FIRESTORE_READ_TIMEOUT_SECONDS))
            snapshots_by_id = {snapshot.id: snapshot for snapshot in snapshots}
            existing_threats = {document_id for document_id in references if snapshots_by_id.get(document_id) and snapshots_by_id[document_id].exists}
            existing_alerts = {
                document_id for document_id in unique
                if (snapshots_by_id.get(alert_references[document_id].id) and snapshots_by_id[alert_references[document_id].id].exists)
                or (snapshots_by_id.get(legacy_alert_references[document_id].id) and snapshots_by_id[legacy_alert_references[document_id].id].exists)
            }
        except Exception as error:
            logger.warning("Firestore existence read failed details=%s elapsed_seconds=%.3f", _safe_exception_chain(error), time.monotonic() - read_started)
            raise FirestoreIngestionError("Firestore duplicate check failed before any URLhaus writes were confirmed.") from error
        read_seconds = time.monotonic() - read_started

        pending = [(document_id, record) for document_id, record in unique.items() if document_id not in existing_threats]
        missing_alerts = [
            (document_id, record)
            for document_id, record in unique.items()
            if document_id in existing_threats and document_id not in existing_alerts
        ]
        imported = 0
        alerts_imported = 0
        write_started = time.monotonic()
        batch_size = max(settings.FIRESTORE_BATCH_SIZE, 1)
        try:
            alert_work = []
            alert_work_ids = set()
            for document_id, record in [*[(document_id, record) for document_id, record in pending], *missing_alerts]:
                alert_reference_id = alert_references[document_id].id
                if alert_reference_id in alert_work_ids:
                    continue
                alert_work_ids.add(alert_reference_id)
                alert_work.append((document_id, record, document_id in {item[0] for item in pending}))
            for offset in range(0, len(alert_work), batch_size):
                chunk = alert_work[offset:offset + batch_size]
                batch = client.batch()
                for document_id, record, is_new_threat in chunk:
                    if is_new_threat:
                        batch.create(references[document_id], self._document(record))
                    batch.create(alert_references[document_id], self._alert_document(record, document_id))
                batch.commit(timeout=_remaining_timeout(deadline, settings.FIRESTORE_WRITE_TIMEOUT_SECONDS))
                imported += sum(1 for _, _, is_new_threat in chunk if is_new_threat)
                alerts_imported += len(chunk)
        except AlreadyExists as error:
            logger.warning("Firestore batch encountered a concurrent duplicate; no batch import count was reported")
            raise FirestoreIngestionError("Firestore reported a concurrent duplicate during batch creation; retry the import safely.") from error
        except Exception as error:
            logger.warning("Firestore batch write failed details=%s elapsed_seconds=%.3f", _safe_exception_chain(error), time.monotonic() - write_started)
            raise FirestoreIngestionError("Firestore did not confirm all URLhaus writes.") from error
        write_seconds = time.monotonic() - write_started
        duplicates = duplicate_count + len(existing_threats)
        alert_duplicates = len(existing_alerts) + max(0, len(unique) - len(alert_work) - len(existing_alerts))
        logger.info("URLhaus Firestore ingestion confirmed imported=%s duplicates=%s alerts_imported=%s alert_duplicates=%s read_seconds=%.3f write_seconds=%.3f total_seconds=%.3f", imported, duplicates, alerts_imported, alert_duplicates, read_seconds, write_seconds, time.monotonic() - started)
        return {"imported": imported, "duplicates": duplicates, "alerts_imported": alerts_imported, "alert_duplicates": alert_duplicates, "firestore_read_seconds": round(read_seconds, 3), "firestore_write_seconds": round(write_seconds, 3)}

    def backfill_missing_alerts(self, dry_run=True, deadline=None):
        """Backfill deterministic alerts for stored URLhaus threats.

        The operation is dry-run by default. It only considers documents whose
        source metadata identifies URLhaus and never changes existing threats.
        """
        started = time.monotonic()
        try:
            client = self.client_factory()
            threat_snapshots = list(client.collection("threats").stream(
                timeout=_remaining_timeout(deadline, settings.FIRESTORE_READ_TIMEOUT_SECONDS)
            ))
        except Exception as error:
            logger.warning("URLhaus alert backfill read failed details=%s", _safe_exception_chain(error))
            raise FirestoreIngestionError("Firestore could not read URLhaus threats for alert backfill.") from error

        candidates = {
            snapshot.id: snapshot.to_dict()
            for snapshot in threat_snapshots
            if isinstance(snapshot.to_dict(), dict)
            and (
                snapshot.to_dict().get("source") == "URLhaus"
                or snapshot.to_dict().get("externalSource") == "URLhaus"
            )
        }
        if not candidates:
            return {"candidates": 0, "missing_alerts": 0, "created": 0, "dry_run": dry_run, "seconds": round(time.monotonic() - started, 3)}

        alert_references = {
            document_id: client.collection("alerts").document(self.alert_id(document_id, threat))
            for document_id, threat in candidates.items()
        }
        legacy_alert_references = {
            document_id: client.collection("alerts").document(self.legacy_alert_id(document_id))
            for document_id in candidates
        }
        try:
            snapshots = client.get_all(
                [*alert_references.values(), *legacy_alert_references.values()],
                timeout=_remaining_timeout(deadline, settings.FIRESTORE_READ_TIMEOUT_SECONDS),
            )
            existing_alert_ids = {snapshot.id for snapshot in snapshots if snapshot.exists}
        except Exception as error:
            logger.warning("URLhaus alert backfill duplicate check failed details=%s", _safe_exception_chain(error))
            raise FirestoreIngestionError("Firestore could not check existing alerts for backfill.") from error

        missing = [
            (document_id, candidates[document_id])
            for document_id in candidates
            if alert_references[document_id].id not in existing_alert_ids and legacy_alert_references[document_id].id not in existing_alert_ids
        ]
        created = 0
        if not dry_run:
            try:
                for offset in range(0, len(missing), max(settings.FIRESTORE_BATCH_SIZE, 1)):
                    chunk = missing[offset:offset + max(settings.FIRESTORE_BATCH_SIZE, 1)]
                    batch = client.batch()
                    for document_id, threat in chunk:
                        batch.create(
                            alert_references[document_id],
                            self._alert_document_from_threat(document_id, threat),
                        )
                    batch.commit(timeout=_remaining_timeout(deadline, settings.FIRESTORE_WRITE_TIMEOUT_SECONDS))
                    created += len(chunk)
            except AlreadyExists as error:
                logger.warning("URLhaus alert backfill encountered a concurrent duplicate")
                raise FirestoreIngestionError("An alert was created concurrently; rerun the dry-run before retrying.") from error
            except Exception as error:
                logger.warning("URLhaus alert backfill write failed details=%s", _safe_exception_chain(error))
                raise FirestoreIngestionError("Firestore did not confirm all URLhaus alert backfill writes.") from error

        result = {
            "candidates": len(candidates),
            "missing_alerts": len(missing),
            "created": created,
            "dry_run": dry_run,
            "seconds": round(time.monotonic() - started, 3),
        }
        logger.info("URLhaus alert backfill completed result=%s", result)
        return result

    def save(self, record):
        result = self.save_many([record])
        return {"document_id": self.document_id(record), "duplicate": result["duplicates"] == 1}


def ingest_recent_urlhaus_records(client=None, store=None):
    started = time.monotonic()
    deadline = started + max(settings.URLHAUS_OPERATION_TIMEOUT_SECONDS, 1)
    client = client or URLhausClient()
    store = store or URLhausThreatStore()
    fetch_started = time.monotonic()
    records = client.fetch_recent(limit=settings.URLHAUS_MAX_RECORDS, deadline=deadline)
    fetch_seconds = time.monotonic() - fetch_started
    write_result = store.save_many(records, deadline=deadline) if hasattr(store, "save_many") else _legacy_save(store, records)
    total_seconds = time.monotonic() - started
    result = {
        "fetched": len(records), "imported": write_result["imported"], "duplicates": write_result["duplicates"],
        "timings": {"urlhaus_seconds": round(fetch_seconds, 3), "firestore_read_seconds": write_result.get("firestore_read_seconds", 0.0), "firestore_write_seconds": write_result.get("firestore_write_seconds", 0.0), "total_seconds": round(total_seconds, 3)},
    }
    logger.info("URLhaus ingestion completed result=%s", result)
    return result


def _legacy_save(store, records):
    imported = 0
    duplicates = 0
    for record in records:
        result = store.save(record)
        if result["duplicate"]:
            duplicates += 1
        else:
            imported += 1
    return {"imported": imported, "duplicates": duplicates}

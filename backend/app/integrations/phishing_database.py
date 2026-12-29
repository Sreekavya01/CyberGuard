"""Authenticated ingestion for the official Phishing.Database active URL feed."""

from datetime import datetime, timezone
import hashlib
import ipaddress
import logging
from urllib.parse import urlsplit, urlunsplit

import certifi
import requests
from firebase_admin import firestore
from google.api_core.exceptions import AlreadyExists, ResourceExhausted

from app.config import settings
from app.firebase.admin import get_firestore_client


logger = logging.getLogger(__name__)
PHISHING_DATABASE_SOURCE = "Phishing.Database"
PHISHING_DATABASE_FEED = "phishing-links-ACTIVE.txt"
PHISHING_DATABASE_CURSOR_COLLECTION = "ingestion_state"
PHISHING_DATABASE_CURSOR_DOCUMENT = "phishing-database"


class PhishingDatabaseConfigurationError(RuntimeError):
    pass


class PhishingDatabaseAPIError(RuntimeError):
    pass


class PhishingDatabaseIngestionError(RuntimeError):
    def __init__(self, message, status="write_failed"):
        super().__init__(message)
        self.status = status


def _safe_error_details(error):
    detail = str(error).replace(settings.PHISHING_DATABASE_LINKS_URL, "[feed-url]")
    if settings.FIREBASE_PROJECT_ID:
        detail = detail.replace(settings.FIREBASE_PROJECT_ID, "[firebase-project]")
    return f"{type(error).__name__}: {detail[:300]}"


def _is_ip_address(hostname):
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def canonicalize_url(value):
    candidate = str(value or "").strip()
    if not candidate or any(character.isspace() for character in candidate):
        return None
    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
        if parsed.scheme.lower() not in {"http", "https"} or not hostname or parsed.username or parsed.password:
            return None
        try:
            parsed.port
        except ValueError:
            return None
        hostname = hostname.rstrip(".").lower()
        if hostname == "localhost":
            return None
        try:
            hostname = hostname.encode("idna").decode("ascii")
        except UnicodeError:
            return None
        if "." not in hostname and not _is_ip_address(hostname):
            return None
        netloc = hostname
        if parsed.port:
            netloc = f"{netloc}:{parsed.port}"
        return urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", parsed.query, ""))
    except ValueError:
        return None


def parse_active_links(text):
    """Parse only full HTTP(S) URLs; listed sites are never requested."""
    records = []
    seen = set()
    skipped = 0
    duplicate_count = 0
    feed_lines = 0
    for raw_line in str(text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        feed_lines += 1
        canonical = canonicalize_url(line)
        if not canonical:
            skipped += 1
            continue
        if canonical in seen:
            duplicate_count += 1
            continue
        seen.add(canonical)
        records.append({"original_url": line, "canonical_url": canonical})
    return {"fetched": feed_lines, "valid": len(records), "skipped": skipped, "duplicates": duplicate_count, "records": records}


class PhishingDatabaseClient:
    def __init__(self, session=None):
        self.session = session or requests.Session()
        if session is None:
            self.session.trust_env = False

    def fetch_active_links(self):
        endpoint = settings.PHISHING_DATABASE_LINKS_URL.strip()
        if not endpoint:
            raise PhishingDatabaseConfigurationError("Phishing.Database ingestion is not configured.")
        try:
            response = self.session.get(
                endpoint,
                headers={"Accept": "text/plain", "User-Agent": "CyberGuard/1.0 Phishing.Database importer"},
                timeout=settings.PHISHING_DATABASE_TIMEOUT_SECONDS,
                verify=certifi.where(),
            )
            response.raise_for_status()
        except requests.Timeout as error:
            logger.warning(
                "Phishing.Database feed request timed out endpoint=%s timeout_seconds=%s",
                endpoint,
                settings.PHISHING_DATABASE_TIMEOUT_SECONDS,
            )
            raise PhishingDatabaseAPIError("Phishing.Database feed request timed out.") from error
        except requests.RequestException as error:
            upstream_response = getattr(error, "response", None)
            status_code = getattr(upstream_response, "status_code", None)
            reason = getattr(upstream_response, "reason", None)
            logger.warning(
                "Phishing.Database feed request failed endpoint=%s status_code=%s reason=%s content_type=%s details=%s",
                endpoint,
                status_code or "no-http-response",
                reason or "none",
                (getattr(upstream_response, "headers", {}) or {}).get("Content-Type", "unknown"),
                _safe_error_details(error),
            )
            if status_code:
                raise PhishingDatabaseAPIError(
                    f"Phishing.Database feed is unavailable (upstream HTTP {status_code} {reason or ''}).".replace("  ", " ").strip()
                ) from error
            raise PhishingDatabaseAPIError(
                "Phishing.Database feed is unavailable (the upstream host could not be reached)."
            ) from error

        parsed = parse_active_links(response.text)
        if not parsed["records"]:
            logger.warning(
                "Phishing.Database feed response was invalid endpoint=%s status_code=%s fetched_lines=%s skipped=%s",
                endpoint,
                response.status_code,
                parsed["fetched"],
                parsed["skipped"],
            )
            raise PhishingDatabaseAPIError(
                "Phishing.Database feed returned no valid HTTP(S) URLs; the upstream response format may have changed."
            )
        return parsed


class PhishingDatabaseThreatStore:
    def __init__(self, client_factory=get_firestore_client):
        self.client_factory = client_factory

    @staticmethod
    def document_id(record):
        return f"phishing-database-{hashlib.sha256(record['canonical_url'].encode('utf-8')).hexdigest()}"

    def load_cursor(self):
        try:
            snapshot = self.client_factory().collection(PHISHING_DATABASE_CURSOR_COLLECTION).document(PHISHING_DATABASE_CURSOR_DOCUMENT).get()
            if not snapshot.exists:
                return {"next_offset": 0}
            data = snapshot.to_dict() or {}
            return {"next_offset": max(int(data.get("next_offset", 0)), 0), "total_valid": int(data.get("total_valid", 0))}
        except (TypeError, ValueError) as error:
            logger.warning("Phishing.Database cursor was invalid; restarting cursor safely error_type=%s", type(error).__name__)
            return {"next_offset": 0}
        except Exception as error:
            logger.exception("Phishing.Database cursor read failed details=%s", _safe_error_details(error))
            raise PhishingDatabaseIngestionError("Firestore could not read the Phishing.Database ingestion cursor.", status="cursor_read_failed") from error

    def save_cursor(self, cursor):
        try:
            reference = self.client_factory().collection(PHISHING_DATABASE_CURSOR_COLLECTION).document(PHISHING_DATABASE_CURSOR_DOCUMENT)
            reference.set({**cursor, "source": PHISHING_DATABASE_SOURCE, "feed": PHISHING_DATABASE_FEED, "updatedAt": firestore.SERVER_TIMESTAMP}, merge=True)
        except Exception as error:
            logger.exception("Phishing.Database cursor write failed details=%s", _safe_error_details(error))
            raise PhishingDatabaseIngestionError("Firestore could not save the Phishing.Database ingestion cursor.", status="cursor_write_failed") from error

    @staticmethod
    def _document(record, ingested_at):
        parsed = urlsplit(record["canonical_url"])
        return {
            "summary": f"Phishing.Database active phishing URL: {record['original_url']}"[:4000],
            "category": "Phishing", "predictedCategory": "Phishing",
            "source": PHISHING_DATABASE_SOURCE, "externalSource": PHISHING_DATABASE_SOURCE,
            "externalId": hashlib.sha256(record["canonical_url"].encode("utf-8")).hexdigest(),
            "originalUrl": record["original_url"], "phishingUrl": record["canonical_url"],
            "sourceFeed": PHISHING_DATABASE_FEED, "host": parsed.hostname, "status": "Active",
            "classifier": "phishing-database-active-feed", "detectionDate": ingested_at,
            "detectedAt": ingested_at, "ingestedAt": ingested_at,
            "createdAt": firestore.SERVER_TIMESTAMP, "updatedAt": firestore.SERVER_TIMESTAMP,
            "tags": ["phishing", "active-feed"],
        }

    def save_many(self, records, ingested_at=None):
        if not records:
            return {"imported": 0, "duplicates": 0, "failed": 0}
        ingested_at = ingested_at or datetime.now(timezone.utc)
        phase = "client_initialization"
        try:
            client = self.client_factory()
            unique = {self.document_id(record): record for record in records}
            references = {document_id: client.collection("threats").document(document_id) for document_id in unique}
            phase = "firestore_existence_read"
            existing = set()
            reference_values = list(references.values())
            for offset in range(0, len(reference_values), max(settings.FIRESTORE_BATCH_SIZE, 1)):
                snapshots = client.get_all(
                    reference_values[offset:offset + max(settings.FIRESTORE_BATCH_SIZE, 1)],
                    timeout=settings.FIRESTORE_READ_TIMEOUT_SECONDS,
                )
                existing.update(snapshot.id for snapshot in snapshots if snapshot.exists)
            pending = [(document_id, record) for document_id, record in unique.items() if document_id not in existing]
            batch_size = max(settings.FIRESTORE_BATCH_SIZE, 1)
            phase = "firestore_batch_commit"
            for offset in range(0, len(pending), batch_size):
                batch = client.batch()
                for document_id, record in pending[offset:offset + batch_size]:
                    batch.create(references[document_id], self._document(record, ingested_at))
                batch.commit(timeout=settings.FIRESTORE_WRITE_TIMEOUT_SECONDS)
            return {"imported": len(pending), "duplicates": len(records) - len(pending), "failed": 0}
        except AlreadyExists as error:
            logger.warning("Phishing.Database Firestore duplicate operation=%s details=%s", "batch_create", _safe_error_details(error))
            raise PhishingDatabaseIngestionError("A Phishing.Database record already exists; retry safely.") from error
        except PhishingDatabaseIngestionError:
            raise
        except ResourceExhausted as error:
            logger.error(
                "Phishing.Database Firestore resource exhaustion operation=%s unique_records=%s details=%s",
                phase,
                len(records),
                _safe_error_details(error),
            )
            raise PhishingDatabaseIngestionError(
                "Firestore rejected the Phishing.Database operation because a Firestore resource or quota was exhausted.",
                status="resource_exhausted",
            ) from error
        except Exception as error:
            logger.exception(
                "Phishing.Database Firestore operation failed operation=%s unique_records=%s details=%s",
                phase,
                len(records),
                _safe_error_details(error),
            )
            raise PhishingDatabaseIngestionError(
                "Firestore could not complete the Phishing.Database operation. Check the backend log for the safe diagnostic category.",
                status="write_failed",
            ) from error


def ingest_phishing_database(client=None, store=None):
    parsed = (client or PhishingDatabaseClient()).fetch_active_links()
    store = store or PhishingDatabaseThreatStore()
    cursor = store.load_cursor()
    total_valid = len(parsed["records"])
    start_offset = min(cursor.get("next_offset", 0), total_valid)
    limit = max(1, min(settings.PHISHING_DATABASE_MAX_RECORDS_PER_FETCH, 1000))
    selected = parsed["records"][start_offset:start_offset + limit]
    write_result = store.save_many(selected)
    next_offset = start_offset + len(selected)
    store.save_cursor({
        "next_offset": next_offset,
        "total_valid": total_valid,
        "processed_total": next_offset,
        "last_processed_at": datetime.now(timezone.utc),
    })
    return {
        "source": PHISHING_DATABASE_SOURCE,
        "feed": PHISHING_DATABASE_FEED,
        "fetched": parsed["fetched"],
        "valid": parsed["valid"],
        "skipped": parsed["skipped"],
        "processed": len(selected),
        "cursor": next_offset,
        "remaining": max(total_valid - next_offset, 0),
        "has_more": next_offset < total_valid,
        "duplicates": parsed["duplicates"] + write_result["duplicates"],
        "failed": write_result["failed"],
        "imported": write_result["imported"],
    }

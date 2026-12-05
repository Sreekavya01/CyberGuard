import logging

from flask import Blueprint, jsonify, request

from app.firebase.admin import FirebaseAuthenticationError, FirebaseConfigurationError, verify_request_token
from app.integrations.urlhaus import (
    FirestoreIngestionError,
    URLhausAPIError,
    URLhausConfigurationError,
    URLhausOperationTimeout,
    ingest_recent_urlhaus_records,
)


urlhaus_bp = Blueprint("urlhaus", __name__)
logger = logging.getLogger(__name__)


@urlhaus_bp.post("/api/ingest/urlhaus")
def ingest_urlhaus():
    """Fetch recent URLhaus malware URLs and persist them through Admin SDK."""
    try:
        verify_request_token(request.headers.get("Authorization"))
    except FirebaseAuthenticationError as error:
        return jsonify({"error": str(error)}), 401
    except FirebaseConfigurationError as error:
        return jsonify({"error": str(error), "firebase_status": "not_configured"}), 503

    try:
        result = ingest_recent_urlhaus_records()
    except URLhausConfigurationError as error:
        return jsonify({"error": str(error), "urlhaus_status": "not_configured"}), 503
    except URLhausAPIError as error:
        return jsonify({"error": str(error), "urlhaus_status": "unavailable"}), 502
    except URLhausOperationTimeout as error:
        return jsonify({"error": str(error), "urlhaus_status": "timeout"}), 504
    except FirestoreIngestionError as error:
        return jsonify({"error": str(error), "firestore_status": "write_failed"}), 503
    except (FirebaseConfigurationError, FileNotFoundError) as error:
        return jsonify({"error": str(error), "firebase_status": "not_configured"}), 503
    except Exception as error:
        logger.exception("Unexpected URLhaus ingestion failure error_type=%s", type(error).__name__)
        return jsonify({"error": "URLhaus records could not be saved to Firestore.", "firestore_status": "write_failed"}), 503

    return jsonify({"source": "URLhaus", **result}), 200

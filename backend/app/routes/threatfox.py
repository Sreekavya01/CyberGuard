import logging

from flask import Blueprint, jsonify, request

from app.firebase.admin import FirebaseAuthenticationError, FirebaseConfigurationError, verify_request_token
from app.integrations.threatfox import (
    ThreatFoxAPIError,
    ThreatFoxConfigurationError,
    ThreatFoxIngestionError,
    ingest_threatfox,
)


threatfox_bp = Blueprint("threatfox", __name__)
logger = logging.getLogger(__name__)


@threatfox_bp.post("/api/ingest/threatfox")
def ingest_threatfox_route():
    try:
        verify_request_token(request.headers.get("Authorization"))
    except FirebaseAuthenticationError as error:
        return jsonify({"error": str(error)}), 401
    except FirebaseConfigurationError as error:
        return jsonify({"error": str(error), "firebase_status": "not_configured"}), 503
    try:
        return jsonify(ingest_threatfox()), 200
    except ThreatFoxConfigurationError as error:
        return jsonify({"error": str(error), "source_status": "not_configured"}), 503
    except ThreatFoxAPIError as error:
        return jsonify({"error": str(error), "source_status": "unavailable"}), 502
    except ThreatFoxIngestionError as error:
        return jsonify({"error": str(error), "firestore_status": error.status}), 503
    except Exception as error:
        logger.exception("Unexpected ThreatFox ingestion failure error_type=%s", type(error).__name__)
        return jsonify({"error": "ThreatFox records could not be saved to Firestore.", "firestore_status": "write_failed"}), 503

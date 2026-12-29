import logging

from flask import Blueprint, jsonify, request

from app.firebase.admin import FirebaseAuthenticationError, FirebaseConfigurationError, verify_request_token
from app.integrations.ransomware_live import (
    RansomwareLiveAPIError,
    RansomwareLiveConfigurationError,
    RansomwareLiveIngestionError,
    ingest_ransomware_live,
)


ransomware_live_bp = Blueprint("ransomware_live", __name__)
logger = logging.getLogger(__name__)


@ransomware_live_bp.post("/api/ingest/ransomware-live")
def ingest_ransomware_live_route():
    try:
        verify_request_token(request.headers.get("Authorization"))
    except FirebaseAuthenticationError as error:
        return jsonify({"error": str(error)}), 401
    except FirebaseConfigurationError as error:
        return jsonify({"error": str(error), "firebase_status": "not_configured"}), 503
    try:
        return jsonify(ingest_ransomware_live()), 200
    except RansomwareLiveConfigurationError as error:
        return jsonify({"error": str(error), "source_status": "not_configured"}), 503
    except RansomwareLiveAPIError as error:
        return jsonify({"error": str(error), "source_status": "unavailable"}), 502
    except RansomwareLiveIngestionError as error:
        return jsonify({"error": str(error), "firestore_status": error.status}), 503
    except Exception as error:
        logger.exception("Unexpected Ransomware.live ingestion failure error_type=%s", type(error).__name__)
        return jsonify({"error": "Ransomware.live records could not be saved to Firestore.", "firestore_status": "write_failed"}), 503

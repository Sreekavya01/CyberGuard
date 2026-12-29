import logging

from flask import Blueprint, jsonify, request

from app.firebase.admin import FirebaseAuthenticationError, FirebaseConfigurationError, verify_request_token
from app.integrations.phishing_database import (
    PhishingDatabaseAPIError,
    PhishingDatabaseConfigurationError,
    PhishingDatabaseIngestionError,
    ingest_phishing_database,
)


phishing_database_bp = Blueprint("phishing_database", __name__)
logger = logging.getLogger(__name__)


@phishing_database_bp.post("/api/ingest/phishing-database")
def ingest_phishing_database_route():
    try:
        verify_request_token(request.headers.get("Authorization"))
    except FirebaseAuthenticationError as error:
        return jsonify({"error": str(error)}), 401
    except FirebaseConfigurationError as error:
        return jsonify({"error": str(error), "firebase_status": "not_configured"}), 503
    try:
        return jsonify(ingest_phishing_database()), 200
    except PhishingDatabaseConfigurationError as error:
        return jsonify({"error": str(error), "source_status": "not_configured"}), 503
    except PhishingDatabaseAPIError as error:
        return jsonify({"error": str(error), "source_status": "unavailable"}), 502
    except PhishingDatabaseIngestionError as error:
        return jsonify({"error": str(error), "firestore_status": error.status}), 503
    except Exception as error:
        logger.exception("Unexpected Phishing.Database ingestion failure error_type=%s", type(error).__name__)
        return jsonify({"error": "Phishing.Database records could not be saved to Firestore.", "firestore_status": "write_failed"}), 503

from flask import Blueprint, jsonify, request

from app.emerging_analysis import EmergingAnalysisError, analyze_emerging_documents
from app.firebase.admin import FirebaseAuthenticationError, FirebaseConfigurationError, verify_request_token


emerging_bp = Blueprint("emerging", __name__)


@emerging_bp.post("/api/emerging/analyze")
def analyze_emerging():
    try:
        verify_request_token(request.headers.get("Authorization"))
    except FirebaseAuthenticationError as error:
        return jsonify({"error": str(error)}), 401
    except FirebaseConfigurationError as error:
        return jsonify({"error": str(error), "firebase_status": "not_configured"}), 503

    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict) or not isinstance(payload.get("documents"), list):
        return jsonify({"error": "Request JSON must include a documents list."}), 400
    try:
        return jsonify(analyze_emerging_documents(payload["documents"])), 200
    except EmergingAnalysisError as error:
        return jsonify({"error": str(error), "analysis_status": "unavailable"}), 503
    except ValueError as error:
        return jsonify({"error": str(error)}), 400

from flask import Blueprint, jsonify, request

from app.config import settings
from app.experimental_classification import ExperimentalClassificationService, ExperimentalModelError
from app.experimental_malware import ExperimentalMalwareModelError, ExperimentalMalwareService
from app.firebase.admin import FirebaseAuthenticationError, FirebaseConfigurationError, verify_request_token


experimental_classification_bp = Blueprint("experimental_classification", __name__)


def _require_firebase_auth():
    """Apply the same Firebase authentication policy to both experimental routes."""
    try:
        return verify_request_token(request.headers.get("Authorization"))
    except FirebaseAuthenticationError as error:
        return jsonify({"error": str(error)}), 401
    except FirebaseConfigurationError as error:
        return jsonify({"error": str(error), "firebase_status": "not_configured"}), 503


@experimental_classification_bp.post("/api/experimental/classify")
def classify_experimental_text():
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return jsonify({"error": "Request JSON must be an object containing a 'text' field."}), 400
    text = payload.get("text")
    if not isinstance(text, str) or not text.strip():
        return jsonify({"error": "Request JSON must include a non-empty string field named 'text'."}), 400
    if len(text) > settings.CLASSIFICATION_MAX_TEXT_LENGTH:
        return jsonify({"error": f"The text is too long for classification. Keep it under {settings.CLASSIFICATION_MAX_TEXT_LENGTH} characters."}), 400

    auth_result = _require_firebase_auth()
    if isinstance(auth_result, tuple):
        return auth_result

    try:
        result = ExperimentalClassificationService().classify(text)
    except FileNotFoundError as error:
        return jsonify({"error": str(error), "model_status": "not_available", "experimental": True}), 503
    except ExperimentalModelError as error:
        return jsonify({"error": str(error), "model_status": "invalid", "experimental": True}), 503
    except ValueError as error:
        return jsonify({"error": str(error)}), 400

    return jsonify(result), 200


@experimental_classification_bp.post("/api/experimental/malware-classify")
def classify_experimental_malware():
    payload = request.get_json(silent=True) or {}
    text = payload.get("text") if isinstance(payload, dict) else None
    if not isinstance(text, str) or not text.strip():
        return jsonify({"error": "Request JSON must include a non-empty string field named 'text'."}), 400
    if len(text) > settings.CLASSIFICATION_MAX_TEXT_LENGTH:
        return jsonify({"error": f"The text is too long for classification. Keep it under {settings.CLASSIFICATION_MAX_TEXT_LENGTH} characters."}), 400
    auth_result = _require_firebase_auth()
    if isinstance(auth_result, tuple):
        return auth_result
    try:
        return jsonify(ExperimentalMalwareService().classify(text)), 200
    except FileNotFoundError as error:
        return jsonify({"error": str(error), "model_status": "not_available", "experimental": True}), 503
    except ExperimentalMalwareModelError as error:
        return jsonify({"error": str(error), "model_status": "invalid", "experimental": True}), 503
    except ValueError as error:
        return jsonify({"error": str(error)}), 400

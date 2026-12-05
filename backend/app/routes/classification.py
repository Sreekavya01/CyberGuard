from flask import Blueprint, jsonify, request

from app.classification.service import ModelConfigurationError, ThreatClassificationService
from app.config import settings
from app.firebase.admin import (
    FirebaseAuthenticationError,
    FirebaseConfigurationError,
    verify_request_token,
)
from app.firebase.threats import FirestoreWriteError, ThreatStore


classification_bp = Blueprint("classification", __name__)


@classification_bp.post("/api/classify")
def classify_text():
    payload = request.get_json(silent=True) or {}
    text = payload.get("text")
    if not isinstance(text, str) or not text.strip():
        return jsonify({"error": "Request JSON must include a non-empty string field named 'text'."}), 400
    if len(text) > settings.CLASSIFICATION_MAX_TEXT_LENGTH:
        return jsonify(
            {
                "error": (
                    "The text is too long for classification. Keep it under "
                    f"{settings.CLASSIFICATION_MAX_TEXT_LENGTH} characters."
                )
            }
        ), 400

    source = payload.get("source", settings.CLASSIFICATION_DEFAULT_SOURCE)
    if not isinstance(source, str) or not source.strip():
        return jsonify({"error": "source must be a non-empty string when provided."}), 400
    if len(source) > 120:
        return jsonify({"error": "source must be 120 characters or fewer."}), 400

    try:
        user = verify_request_token(request.headers.get("Authorization"))
    except FirebaseAuthenticationError as error:
        return jsonify({"error": str(error)}), 401
    except FirebaseConfigurationError as error:
        return jsonify({"error": str(error), "firebase_status": "not_configured"}), 503

    try:
        prediction = ThreatClassificationService().classify(text)
    except FileNotFoundError as error:
        return jsonify({"error": str(error), "model_status": "not_trained"}), 503
    except ModelConfigurationError as error:
        return jsonify({"error": str(error), "model_status": "invalid"}), 503
    except ValueError as error:
        return jsonify({"error": str(error)}), 400

    try:
        stored = ThreatStore().save_classification(
            text=prediction["text"],
            category=prediction["category"],
            source=source,
            user=user,
        )
    except FirebaseConfigurationError as error:
        return jsonify({"error": str(error), "firebase_status": "not_configured"}), 503
    except FirestoreWriteError as error:
        return jsonify({"error": str(error), "firestore_status": "write_failed"}), 503
    except ValueError as error:
        return jsonify({"error": str(error)}), 400

    return jsonify(
        {
            "category": prediction["category"],
            "source": " ".join(source.split()),
            "status": "New",
            "confidence": None,
            "confidence_supported": False,
            "severity": None,
            "model_loaded": prediction["model_loaded"],
            **stored,
        }
    ), 200 if stored["duplicate"] else 201

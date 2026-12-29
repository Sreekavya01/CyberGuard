from flask import Blueprint, jsonify, request
from firebase_admin import firestore
from google.api_core.exceptions import NotFound

from app.firebase.admin import FirebaseAuthenticationError, FirebaseConfigurationError, get_firestore_client, verify_request_token


alerts_bp = Blueprint("alerts", __name__)


@alerts_bp.patch("/api/alerts/<alert_id>/read")
def mark_alert_read(alert_id):
    try:
        verify_request_token(request.headers.get("Authorization"))
    except FirebaseAuthenticationError as error:
        return jsonify({"error": str(error)}), 401
    except FirebaseConfigurationError as error:
        return jsonify({"error": str(error), "firebase_status": "not_configured"}), 503

    if not alert_id or len(alert_id) > 200:
        return jsonify({"error": "The alert ID is invalid."}), 400

    try:
        get_firestore_client().collection("alerts").document(alert_id).update(
            {"read": True, "updatedAt": firestore.SERVER_TIMESTAMP}
        )
    except NotFound:
        return jsonify({"error": "The alert record was not found."}), 404
    except Exception:
        return jsonify({"error": "The alert could not be marked as read.", "firestore_status": "write_failed"}), 503

    return jsonify({"alert_id": alert_id, "read": True}), 200


@alerts_bp.patch("/api/threats/<threat_id>/note")
def save_threat_note(threat_id):
    try:
        verify_request_token(request.headers.get("Authorization"))
    except FirebaseAuthenticationError as error:
        return jsonify({"error": str(error)}), 401
    except FirebaseConfigurationError as error:
        return jsonify({"error": str(error), "firebase_status": "not_configured"}), 503

    if not threat_id or len(threat_id) > 200:
        return jsonify({"error": "The threat ID is invalid."}), 400
    payload = request.get_json(silent=True) or {}
    note = payload.get("note")
    if not isinstance(note, str) or not note.strip():
        return jsonify({"error": "Enter a note before saving."}), 400
    if len(note.strip()) > 4000:
        return jsonify({"error": "Notes must be 4,000 characters or fewer."}), 400

    try:
        reference = get_firestore_client().collection("threats").document(threat_id)
        if not reference.get().exists:
            return jsonify({"error": "The threat record was not found."}), 404
        reference.update({
            "analystNote": note.strip(),
            "analystNoteUpdatedAt": firestore.SERVER_TIMESTAMP,
        })
    except NotFound:
        return jsonify({"error": "The threat record was not found."}), 404
    except Exception:
        return jsonify({"error": "The note could not be saved.", "firestore_status": "write_failed"}), 503

    return jsonify({"threat_id": threat_id, "note": note.strip(), "saved": True}), 200

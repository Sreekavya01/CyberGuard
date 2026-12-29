"""Protected CyberGuard AI chatbot endpoint."""

from flask import Blueprint, jsonify, request

from app.chat import ChatConfigurationError, ChatProviderError, GeminiChatService
from app.config import settings
from app.firebase.admin import FirebaseAuthenticationError, FirebaseConfigurationError, verify_request_token


chat_bp = Blueprint("chat", __name__)


def _validate_payload(payload):
    if not isinstance(payload, dict):
        return "Request JSON must be an object containing a message and optional history."
    message = payload.get("message")
    if not isinstance(message, str) or not message.strip():
        return "Request JSON must include a non-empty string field named 'message'."
    if len(message) > settings.CHAT_MAX_MESSAGE_LENGTH:
        return f"The message is too long. Keep it under {settings.CHAT_MAX_MESSAGE_LENGTH} characters."
    history = payload.get("history", [])
    if not isinstance(history, list):
        return "The optional history field must be a list."
    if len(history) > settings.CHAT_MAX_HISTORY_MESSAGES:
        return f"Conversation history is limited to {settings.CHAT_MAX_HISTORY_MESSAGES} messages."
    for item in history:
        if not isinstance(item, dict) or item.get("role") not in {"user", "assistant", "model"}:
            return "Each history item must contain a user or assistant role."
        if not isinstance(item.get("content"), str) or not item["content"].strip():
            return "Each history item must contain non-empty text content."
        if len(item["content"]) > settings.CHAT_MAX_HISTORY_MESSAGE_LENGTH:
            return f"Each history message must be under {settings.CHAT_MAX_HISTORY_MESSAGE_LENGTH} characters."
    return None


@chat_bp.post("/api/chat")
def chat():
    try:
        verify_request_token(request.headers.get("Authorization"))
    except FirebaseAuthenticationError as error:
        return jsonify({"error": str(error)}), 401
    except FirebaseConfigurationError as error:
        return jsonify({"error": str(error), "firebase_status": "not_configured"}), 503

    payload = request.get_json(silent=True)
    validation_error = _validate_payload(payload)
    if validation_error:
        return jsonify({"error": validation_error}), 400

    history = payload.get("history", [])
    message = payload["message"].strip()
    try:
        return jsonify(GeminiChatService().generate(history, message)), 200
    except ChatConfigurationError as error:
        return jsonify({"error": str(error), "chat_status": "not_configured"}), 503
    except ChatProviderError as error:
        status_code = 429 if error.status == "rate_limited" else 503
        return jsonify({"error": str(error), "chat_status": error.status}), status_code

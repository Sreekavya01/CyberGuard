from flask import Blueprint, jsonify

from app.config import settings


health_bp = Blueprint("health", __name__)


@health_bp.get("/api/health")
def health_check():
    credential_path = settings.firebase_credentials_file()
    model_path = settings.model_artifact_file()
    firebase_status = (
        "ready"
        if credential_path and credential_path.is_file()
        else "configured_path_missing"
        if credential_path
        else "not_configured"
    )
    return jsonify(
        {
            "status": "ok",
            "service": "cyberguard-backend",
            "ml_model": {
                "status": "available" if model_path.is_file() else "not_trained",
                "message": "A joblib artifact exists; inference loads it on demand." if model_path.is_file() else "No trained machine learning model artifact is available yet.",
            },
            "firebase_admin": {
                "status": firebase_status,
                "message": "Credentials are loaded only when a Firebase service requests them; the health check never reads the private key.",
            },
        }
    )

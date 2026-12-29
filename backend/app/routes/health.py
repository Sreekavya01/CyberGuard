from flask import Blueprint, jsonify
import joblib

from app.config import settings


health_bp = Blueprint("health", __name__)


def _network_model_status(path):
    if not path.is_file():
        return {"status": "not_trained", "metrics": None}
    try:
        bundle = joblib.load(path)
        metrics = bundle.get("metrics", {})
        return {
            "status": "available",
            "model_name": bundle.get("model_name"),
            "trained_at": bundle.get("trained_at"),
            "metrics": {key: metrics.get(key) for key in ("accuracy", "precision_macro", "recall_macro", "f1_macro", "precision", "recall", "f1")},
        }
    except Exception:
        return {"status": "invalid", "metrics": None}


@health_bp.get("/api/health")
def health_check():
    credential_path = settings.firebase_credentials_file()
    model_path = settings.model_artifact_file()
    phishing_spam_path = settings.experimental_model_artifact_file()
    malware_path = settings.experimental_malware_model_artifact_file()
    botnet_path = settings.botnet_model_artifact_file()
    ransomware_path = settings.ransomware_model_artifact_file()
    botnet_status = _network_model_status(botnet_path)
    ransomware_status = _network_model_status(ransomware_path)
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
            "experimental_models": {
                "phishing_spam": "available" if phishing_spam_path.is_file() else "not_available",
                "malware_detector": "available" if malware_path.is_file() else "not_available",
            },
            "network_models": {
                "botnets": botnet_status,
            },
            "category_models": {
                "Malware": {"status": "available" if malware_path.is_file() else "not_trained", "type": "experimental"},
                "Phishing": {"status": "available" if phishing_spam_path.is_file() else "not_trained", "type": "experimental"},
                "Spam": {"status": "available" if phishing_spam_path.is_file() else "not_trained", "type": "experimental"},
                "Botnets": {"status": botnet_status["status"], "type": "network", "metrics": botnet_status.get("metrics")},
                "Ransomware": {"status": ransomware_status["status"], "type": "behavioral", "metrics": ransomware_status.get("metrics")},
            },
        }
    )

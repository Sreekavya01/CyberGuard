"""Authenticated aggregate counts for the dashboard."""

import csv
import logging

from flask import Blueprint, jsonify, request
from google.api_core.exceptions import ResourceExhausted

from app.config import settings
from app.firebase.admin import FirebaseAuthenticationError, FirebaseConfigurationError, get_firestore_client, verify_request_token


metrics_bp = Blueprint("metrics", __name__)
logger = logging.getLogger(__name__)
LIVE_CATEGORIES = ("Malware", "Phishing", "Ransomware", "Botnets")
TRAINING_CATEGORIES = ("Phishing", "Spam", "Malware", "Ransomware")


class MetricsError(RuntimeError):
    pass


def _count_firestore_categories():
    client = get_firestore_client()
    counts = {category: 0 for category in LIVE_CATEGORIES}
    threats = client.collection("threats")
    total_threats = _aggregate_count(threats)
    for category in LIVE_CATEGORIES:
        query = threats.where("category", "==", category)
        counts[category] = _aggregate_count(query)
    return counts, total_threats


def _aggregate_count(query):
    results = query.count(alias="total").get(timeout=settings.FIRESTORE_READ_TIMEOUT_SECONDS)
    if not results:
        return 0
    return int(results[0][0].value)


def _count_approved_training():
    dataset_path = settings.approved_training_dataset_file()
    if not dataset_path.is_file():
        raise MetricsError(f"Approved training dataset was not found at {dataset_path}.")
    counts = {category: 0 for category in TRAINING_CATEGORIES}
    with dataset_path.open("r", encoding="utf-8", newline="") as dataset_file:
        for row in csv.DictReader(dataset_file):
            if row.get("review_status", "").strip().lower() == "approved" and row.get("category") in counts:
                counts[row["category"]] += 1
    return counts


@metrics_bp.get("/api/metrics/category-counts")
def category_counts():
    try:
        verify_request_token(request.headers.get("Authorization"))
    except FirebaseAuthenticationError as error:
        return jsonify({"error": str(error)}), 401
    except FirebaseConfigurationError as error:
        return jsonify({"error": str(error), "firebase_status": "not_configured"}), 503
    try:
        live_counts, total_threats = _count_firestore_categories()
        training_counts = _count_approved_training()
    except MetricsError as error:
        return jsonify({"error": str(error), "metrics_status": "not_configured"}), 503
    except ResourceExhausted:
        logger.warning("Dashboard category count aggregation hit Firestore quota", exc_info=True)
        return jsonify({
            "error": "Firestore read quota is temporarily exhausted. Existing dashboard data was preserved; retry later.",
            "metrics_status": "quota_exceeded",
            "retry_after_seconds": 60,
        }), 503
    except Exception as error:
        logger.exception("Dashboard category count aggregation failed error_type=%s", type(error).__name__)
        return jsonify({"error": "Dashboard category counts are temporarily unavailable.", "metrics_status": "read_failed"}), 503
    return jsonify({
        "live_threats": live_counts,
        "live_threat_total": total_threats,
        "approved_training": training_counts,
        "sources": {
            "live_threats": "Firestore threats collection",
            "approved_training": str(settings.approved_training_dataset_file()),
        },
    }), 200

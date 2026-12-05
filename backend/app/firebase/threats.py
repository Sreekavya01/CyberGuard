import hashlib

from firebase_admin import firestore
from google.api_core.exceptions import AlreadyExists

from app.classification.labels import canonicalize_category
from app.config import settings
from app.firebase.admin import FirebaseConfigurationError, get_firestore_client


class FirestoreWriteError(RuntimeError):
    """Raised when a classification cannot be persisted safely."""


def _normalized_text(text):
    return " ".join(text.split()).strip()


def _deduplication_key(text, category, source):
    value = f"{source}\0{category}\0{_normalized_text(text).casefold()}"
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class ThreatStore:
    """Persist authenticated model classifications in the Firestore threats collection."""

    def __init__(self, client_factory=get_firestore_client):
        self.client_factory = client_factory

    def save_classification(self, text, category, source, user):
        canonical_category = canonicalize_category(category)
        if canonical_category is None:
            raise ValueError("The predicted category is not one of the supported CyberGuard categories.")

        safe_text = _normalized_text(text)
        safe_source = _normalized_text(source)
        if not safe_text:
            raise ValueError("The classification text cannot be empty.")
        if not safe_source:
            raise ValueError("The classification source cannot be empty.")

        try:
            client = self.client_factory()
        except (FileNotFoundError, RuntimeError) as error:
            raise FirebaseConfigurationError(str(error)) from error
        except Exception as error:
            raise FirestoreWriteError(
                "Firestore could not initialize. Check the Firebase Admin configuration."
            ) from error

        document_id = _deduplication_key(safe_text, canonical_category, safe_source)
        document_reference = client.collection("threats").document(document_id)

        try:
            existing = document_reference.get()
            if existing.exists:
                return {
                    "threat_id": document_id,
                    "stored": False,
                    "duplicate": True,
                }

            user_id = user.get("uid") if isinstance(user, dict) else None
            document_reference.create(
                {
                    "summary": safe_text[: settings.CLASSIFICATION_MAX_SUMMARY_LENGTH],
                    "category": canonical_category,
                    "predictedCategory": canonical_category,
                    "source": safe_source,
                    "detectionDate": firestore.SERVER_TIMESTAMP,
                    "detectedAt": firestore.SERVER_TIMESTAMP,
                    "createdAt": firestore.SERVER_TIMESTAMP,
                    "updatedAt": firestore.SERVER_TIMESTAMP,
                    "status": "New",
                    "createdBy": user_id,
                    "classifier": "tfidf-linear-svm",
                    "deduplicationKey": document_id,
                }
            )
        except AlreadyExists:
            return {
                "threat_id": document_id,
                "stored": False,
                "duplicate": True,
            }
        except Exception as error:
            raise FirestoreWriteError(
                "The classification succeeded, but Firestore could not save the threat record."
            ) from error

        return {
            "threat_id": document_id,
            "stored": True,
            "duplicate": False,
        }

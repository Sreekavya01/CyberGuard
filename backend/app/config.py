from os import getenv
from pathlib import Path

from dotenv import load_dotenv


BACKEND_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(BACKEND_ROOT / ".env")


class Settings:
    HOST = getenv("BACKEND_HOST", "127.0.0.1")
    PORT = int(getenv("BACKEND_PORT", "5000"))
    DEBUG = getenv("BACKEND_DEBUG", "false").lower() == "true"
    FRONTEND_ORIGIN = getenv("FRONTEND_ORIGIN", "http://localhost:5173")
    FRONTEND_ORIGINS = tuple(
        origin.strip().rstrip("/")
        for origin in getenv("FRONTEND_ORIGINS", FRONTEND_ORIGIN).split(",")
        if origin.strip()
    )
    FIREBASE_PROJECT_ID = getenv("FIREBASE_PROJECT_ID", "")
    FIREBASE_CREDENTIALS_PATH = getenv("FIREBASE_CREDENTIALS_PATH", "")
    FIREBASE_AUTH_NO_PROXY = getenv(
        "FIREBASE_AUTH_NO_PROXY",
        "www.googleapis.com,identitytoolkit.googleapis.com",
    )
    ABUSECH_AUTH_KEY = getenv("ABUSECH_AUTH_KEY", "")
    URLHAUS_API_URL = getenv(
        "URLHAUS_API_URL",
        "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/{limit}/",
    )
    URLHAUS_USE_PROXY = getenv("URLHAUS_USE_PROXY", "false").lower() == "true"
    URLHAUS_TIMEOUT_SECONDS = int(getenv("URLHAUS_TIMEOUT_SECONDS", "30"))
    URLHAUS_MAX_RECORDS = int(getenv("URLHAUS_MAX_RECORDS", "100"))
    URLHAUS_CONNECT_TIMEOUT_SECONDS = int(getenv("URLHAUS_CONNECT_TIMEOUT_SECONDS", "10"))
    URLHAUS_READ_TIMEOUT_SECONDS = int(getenv("URLHAUS_READ_TIMEOUT_SECONDS", "30"))
    URLHAUS_OPERATION_TIMEOUT_SECONDS = int(getenv("URLHAUS_OPERATION_TIMEOUT_SECONDS", "90"))
    FIRESTORE_READ_TIMEOUT_SECONDS = int(getenv("FIRESTORE_READ_TIMEOUT_SECONDS", "15"))
    FIRESTORE_WRITE_TIMEOUT_SECONDS = int(getenv("FIRESTORE_WRITE_TIMEOUT_SECONDS", "30"))
    FIRESTORE_BATCH_SIZE = int(getenv("FIRESTORE_BATCH_SIZE", "100"))
    FIREBASE_AUTH_TIMEOUT_SECONDS = int(getenv("FIREBASE_AUTH_TIMEOUT_SECONDS", "10"))
    MODEL_ARTIFACT_PATH = getenv("MODEL_ARTIFACT_PATH", "./artifacts/threat_classifier.joblib")
    CLASSIFICATION_MAX_TEXT_LENGTH = int(getenv("CLASSIFICATION_MAX_TEXT_LENGTH", "10000"))
    CLASSIFICATION_MAX_SUMMARY_LENGTH = int(getenv("CLASSIFICATION_MAX_SUMMARY_LENGTH", "4000"))
    CLASSIFICATION_DEFAULT_SOURCE = getenv("CLASSIFICATION_DEFAULT_SOURCE", "Python ML backend")

    @classmethod
    def firebase_credentials_file(cls):
        if not cls.FIREBASE_CREDENTIALS_PATH:
            return None
        path = Path(cls.FIREBASE_CREDENTIALS_PATH)
        return path if path.is_absolute() else (BACKEND_ROOT / path).resolve()

    @classmethod
    def model_artifact_file(cls):
        path = Path(cls.MODEL_ARTIFACT_PATH)
        return path if path.is_absolute() else (BACKEND_ROOT / path).resolve()


settings = Settings()

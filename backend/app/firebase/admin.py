from firebase_admin import auth, credentials, firestore, get_app, initialize_app
from google.auth.transport.requests import Request as GoogleAuthRequest

from app.config import settings


class _TimedGoogleAuthRequest(GoogleAuthRequest):
    def __call__(self, url, method="GET", body=None, headers=None, timeout=None, **kwargs):
        return super().__call__(
            url,
            method=method,
            body=body,
            headers=headers,
            timeout=settings.FIREBASE_AUTH_TIMEOUT_SECONDS,
            **kwargs,
        )


def get_firebase_app():
    """Initialize Firebase Admin lazily from a local service-account file."""
    try:
        app = get_app()
        if settings.FIREBASE_PROJECT_ID and app.project_id != settings.FIREBASE_PROJECT_ID:
            raise RuntimeError(
                "The initialized Firebase Admin app does not match FIREBASE_PROJECT_ID."
            )
        return app
    except ValueError:
        credential_path = settings.firebase_credentials_file()
        if credential_path is None:
            raise RuntimeError(
                "FIREBASE_CREDENTIALS_PATH is not configured. See backend/.env.example."
            )
        if not credential_path.is_file():
            raise FileNotFoundError(
                f"Firebase service-account file was not found: {credential_path}"
            )

        options = {}
        if settings.FIREBASE_PROJECT_ID:
            options["projectId"] = settings.FIREBASE_PROJECT_ID
        return initialize_app(credentials.Certificate(str(credential_path)), options or None)


def get_firestore_client():
    """Return a Firestore client without exposing credentials to the frontend."""
    firebase_app = get_firebase_app()
    app_credential = firebase_app.credential.get_credential()
    if not app_credential.valid:
        try:
            app_credential.refresh(_TimedGoogleAuthRequest())
        except Exception as error:
            raise RuntimeError(
                "Firebase Admin credentials could not obtain an access token."
            ) from error
    return firestore.client()


class FirebaseConfigurationError(RuntimeError):
    """Raised when the backend cannot initialize its private Firebase Admin client."""


class FirebaseAuthenticationError(RuntimeError):
    """Raised when a request does not contain a verifiable Firebase ID token."""


def verify_request_token(authorization_header):
    """Verify a Firebase ID token from an Authorization: Bearer header."""
    if not authorization_header:
        raise FirebaseAuthenticationError("A Firebase ID token is required in the Authorization header.")

    scheme, separator, token = authorization_header.partition(" ")
    if scheme.lower() != "bearer" or not separator or not token.strip():
        raise FirebaseAuthenticationError("Use the Authorization header format: Bearer <Firebase ID token>.")

    try:
        firebase_app = get_firebase_app()
    except (FileNotFoundError, RuntimeError) as error:
        raise FirebaseConfigurationError(str(error)) from error
    except Exception as error:
        raise FirebaseConfigurationError(
            "Firebase Admin SDK could not initialize. Check the local service-account configuration."
        ) from error

    try:
        return auth.verify_id_token(token.strip(), app=firebase_app)
    except Exception as error:
        raise FirebaseAuthenticationError(
            "The Firebase ID token is missing, expired, or invalid. Sign in again and retry."
        ) from error

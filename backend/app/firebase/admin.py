import logging
import os

from firebase_admin import auth, credentials, firestore, get_app, initialize_app
from google.auth import exceptions as google_auth_exceptions
from google.auth.transport.requests import Request as GoogleAuthRequest

from app.config import settings


logger = logging.getLogger(__name__)


def _configure_firebase_auth_no_proxy():
    """Keep Firebase Auth requests off an unavailable local proxy.

    The Admin SDK uses requests internally for certificate retrieval and the
    revoked-token user lookup.  Preserve any existing proxy bypasses and add
    only the Firebase hosts; all other application HTTP traffic is unchanged.
    """
    configured_hosts = {
        host.strip()
        for host in settings.FIREBASE_AUTH_NO_PROXY.split(",")
        if host.strip()
    }
    existing_hosts = {
        host.strip()
        for host in os.environ.get("NO_PROXY", "").split(",")
        if host.strip()
    }
    merged_hosts = existing_hosts | configured_hosts
    if merged_hosts:
        os.environ["NO_PROXY"] = ",".join(sorted(merged_hosts))
        os.environ["no_proxy"] = os.environ["NO_PROXY"]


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
        # The Admin credential refresh uses Google's OAuth token endpoint too.
        # Apply the same Firebase-host proxy bypass used by ID-token checks
        # before refreshing, otherwise a dead local proxy can make Firestore
        # reads fail even when the service-account file is valid.
        _configure_firebase_auth_no_proxy()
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


def _verification_error_category(error):
    """Return a safe, non-sensitive category for a Firebase verification error."""
    if isinstance(error, auth.ExpiredIdTokenError):
        return "expired_token"
    if isinstance(error, auth.RevokedIdTokenError):
        return "revoked_token"
    if isinstance(error, auth.InvalidIdTokenError):
        return "invalid_token"
    if isinstance(error, (auth.CertificateFetchError, google_auth_exceptions.RefreshError)):
        return "firebase_auth_service_unavailable"
    return "verification_failed"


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

    _configure_firebase_auth_no_proxy()
    try:
        return auth.verify_id_token(token.strip(), app=firebase_app, check_revoked=True)
    except (auth.ExpiredIdTokenError, auth.RevokedIdTokenError, auth.InvalidIdTokenError) as error:
        category = _verification_error_category(error)
        logger.warning(
            "Firebase ID token verification rejected category=%s exception_class=%s",
            category,
            type(error).__name__,
        )
        raise FirebaseAuthenticationError(
            "The Firebase ID token is missing, expired, revoked, or invalid. Sign in again and retry."
        ) from error
    except (auth.CertificateFetchError, google_auth_exceptions.RefreshError) as error:
        category = _verification_error_category(error)
        logger.error(
            "Firebase ID token verification unavailable category=%s exception_class=%s",
            category,
            type(error).__name__,
        )
        raise FirebaseConfigurationError(
            "Firebase Auth verification is temporarily unavailable. Try again later."
        ) from error
    except Exception as error:
        category = _verification_error_category(error)
        logger.error(
            "Firebase ID token verification failed category=%s exception_class=%s",
            category,
            type(error).__name__,
        )
        raise FirebaseAuthenticationError(
            "The Firebase ID token is missing, expired, revoked, or invalid. Sign in again and retry."
        ) from error

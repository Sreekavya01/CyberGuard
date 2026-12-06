"""Revoke Firebase refresh tokens for one local administrator-selected account.

This is intentionally a local, one-time administrative script. It does not
create an HTTP endpoint and never asks for or prints a password, ID token, or
service-account credential.
"""

import sys
from pathlib import Path


BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from firebase_admin import auth

from app.firebase.admin import get_firebase_app


def main():
    email = input("Firebase account email: ").strip()
    if not email or "@" not in email:
        print("Enter a valid Firebase account email.")
        return 2

    try:
        firebase_app = get_firebase_app()
        user = auth.get_user_by_email(email, app=firebase_app)
        auth.revoke_refresh_tokens(user.uid, app=firebase_app)
    except Exception:
        # Do not print SDK exception details: they may contain account or
        # credential-related information. The local operator can inspect the
        # process exit code and Firebase Admin logs if needed.
        print("Could not revoke sessions for that Firebase account.")
        return 1

    print("All refresh tokens for the requested Firebase account were revoked.")
    print("The user must sign in again on every device and browser session.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Gemini-backed CyberGuard cybersecurity assistant."""

import logging
from typing import Any

from google import genai

from app.config import settings


logger = logging.getLogger(__name__)

SYSTEM_INSTRUCTION = """
You are CyberGuard's Cybersecurity Intelligence Assistant.
Answer in a beginner-friendly, accurate, calm and cybersecurity-focused way.
You may explain malware, phishing, ransomware, botnets, spam, prevention,
incident response and the features of the CyberGuard project.
Do not claim certainty when evidence is incomplete. Distinguish observations,
reports, experimental ML signals and confirmed incidents. Do not invent threat
records, sources, confidence scores or live intelligence. Do not provide
instructions that facilitate credential theft, malware deployment, evasion,
unauthorized access or destructive activity. For an active incident, prioritize
safe containment, evidence preservation, credential protection and contacting
qualified responders. Explain when a question is outside cybersecurity scope.
""".strip()


class ChatConfigurationError(RuntimeError):
    """Raised when Gemini is not configured on the backend."""


class ChatProviderError(RuntimeError):
    """Raised when Gemini cannot complete a request."""

    def __init__(self, message, status="provider_error"):
        super().__init__(message)
        self.status = status


def _provider_error_details(error: Exception) -> tuple[Any, str]:
    """Extract useful provider diagnostics without serializing the exception."""
    status_code = getattr(error, "status_code", None) or getattr(error, "code", None)
    response = getattr(error, "response", None)
    status_code = status_code or getattr(response, "status_code", None)
    message = str(getattr(error, "message", None) or str(error) or type(error).__name__)
    # google-genai uses symbolic ``status`` values and puts the human-readable
    # message on ``message``; retain both when the numeric HTTP code is absent.
    status = getattr(error, "status", None)
    if not status_code and status:
        status_code = status
    secret = settings.GEMINI_API_KEY
    if secret:
        message = message.replace(secret, "[REDACTED]")
    return status_code, " ".join(str(message).split())[:500]


def _is_status(status_code, *values):
    return status_code in values or str(status_code).upper() in {str(value).upper() for value in values}


def _history_input(history):
    conversation = []
    for item in history:
        role = "model_output" if item["role"] in {"assistant", "model"} else "user_input"
        conversation.append(
            {
                "type": role,
                "content": [{"type": "text", "text": item["content"]}],
            }
        )
    return conversation


class GeminiChatService:
    def __init__(self, client_factory=None):
        if not settings.GEMINI_API_KEY:
            raise ChatConfigurationError("The Gemini API is not configured on the backend.")
        # The factory is invoked for every request.  A client is deliberately
        # not retained on this service: google-genai clients are closeable and
        # a closed client cannot be used for a later request.
        self.client_factory = client_factory or (lambda: genai.Client(api_key=settings.GEMINI_API_KEY))

    def generate(self, history, message):
        conversation = _history_input(history)
        conversation.append({"type": "user_input", "content": [{"type": "text", "text": message}]})
        client = None
        try:
            client = self.client_factory()
            response = client.interactions.create(
                model=settings.GEMINI_MODEL,
                input=conversation,
                system_instruction=SYSTEM_INSTRUCTION,
                generation_config={
                    "temperature": 0.2,
                    "max_output_tokens": settings.CHAT_MAX_OUTPUT_TOKENS,
                },
            )
        except Exception as error:
            status_code, provider_message = _provider_error_details(error)
            logger.warning(
                "Gemini chat request failed exception_class=%s model=%s status_code=%s provider_message=%s",
                type(error).__name__,
                settings.GEMINI_MODEL,
                status_code,
                provider_message,
            )
            if _is_status(status_code, 429, "RESOURCE_EXHAUSTED") or "ResourceExhausted" in type(error).__name__:
                raise ChatProviderError("Gemini rate limit reached. Please wait and try again.", "rate_limited") from error
            if _is_status(status_code, 401, 403, "UNAUTHENTICATED", "PERMISSION_DENIED"):
                raise ChatProviderError("Gemini rejected the backend API configuration.", "provider_auth_failed") from error
            if _is_status(status_code, 404, "NOT_FOUND"):
                raise ChatProviderError("The configured Gemini model is unavailable.", "model_unavailable") from error
            raise ChatProviderError("Gemini is temporarily unavailable. Please try again later.", "provider_unavailable") from error
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception as close_error:
                    # Cleanup must not turn a successful response into a 503,
                    # and must not hide the original provider exception.
                    logger.warning(
                        "Gemini client cleanup failed exception_class=%s provider_message=%s",
                        type(close_error).__name__,
                        _provider_error_details(close_error)[1],
                    )

        reply = getattr(response, "output_text", None)
        if not isinstance(reply, str) or not reply.strip():
            raise ChatProviderError("Gemini returned no usable assistant response.", "empty_response")
        return {"reply": reply.strip(), "model": settings.GEMINI_MODEL, "assistant": "CyberGuard Cybersecurity Intelligence Assistant"}

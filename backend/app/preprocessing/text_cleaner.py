import re


WHITESPACE_RE = re.compile(r"\s+")
CONTROL_CHARACTER_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
URL_RE = re.compile(r"https?://\S+|www\.\S+", re.IGNORECASE)
IP_ADDRESS_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def clean_text(text: str) -> str:
    """Normalize text without applying threat labels or making predictions."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    text = CONTROL_CHARACTER_RE.sub(" ", text)
    return WHITESPACE_RE.sub(" ", text).strip()


def clean_for_tfidf(text: str) -> str:
    """Normalize cybersecurity text while preserving useful URL/IP indicators."""
    text = clean_text(text).lower()
    text = URL_RE.sub(" url_token ", text)
    text = IP_ADDRESS_RE.sub(" ip_token ", text)
    return WHITESPACE_RE.sub(" ", text).strip()

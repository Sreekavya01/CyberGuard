THREAT_CATEGORIES = (
    "DDoS",
    "Botnets",
    "Malware",
    "Phishing",
    "Spam",
    "Ransomware",
)

_CATEGORY_LOOKUP = {category.casefold(): category for category in THREAT_CATEGORIES}


def canonicalize_category(value):
    if not isinstance(value, str):
        return None
    return _CATEGORY_LOOKUP.get(value.strip().casefold())

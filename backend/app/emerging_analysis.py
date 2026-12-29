"""Evidence-based topic and trend analysis for the Emerging Threats page."""

from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import re

import numpy as np
from sklearn.decomposition import LatentDirichletAllocation, NMF
from sklearn.feature_extraction.text import CountVectorizer, TfidfVectorizer

from app.preprocessing.text_cleaner import clean_for_tfidf, clean_text


MIN_DOCUMENTS = 30
MAX_DOCUMENTS = 5000
TOPIC_COUNT = 5
URL_RE = re.compile(r"https?://\S+|www\.\S+", re.IGNORECASE)


class EmergingAnalysisError(RuntimeError):
    """Raised when topic analysis cannot be performed safely."""


def _parse_date(value):
    if not value:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, dict) and "seconds" in value:
        try:
            return datetime.fromtimestamp(float(value["seconds"]), tz=timezone.utc)
        except (TypeError, ValueError, OSError):
            return None
    text = str(value).strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _is_verified_urlhaus(record):
    source = str(record.get("source") or "").strip().casefold()
    external_source = str(record.get("externalSource") or record.get("external_source") or "").strip().casefold()
    external_id = record.get("externalId", record.get("external_id"))
    malware_url = str(record.get("malwareUrl") or record.get("malware_url") or "").strip()
    return source == "urlhaus" and external_source == "urlhaus" and external_id not in (None, "") and bool(malware_url)


def _record_text(record):
    values = [
        record.get("text"),
        record.get("summary"),
        record.get("description"),
        record.get("threat"),
        record.get("tags"),
    ]
    text = " ".join(str(value) for value in values if value not in (None, ""))
    return clean_text(URL_RE.sub(" url_token ", text))


def _prepare_documents(documents):
    unique = []
    seen_identity = set()
    seen_text = set()
    excluded = Counter()
    for record in documents:
        if not isinstance(record, dict):
            excluded["invalid_record"] += 1
            continue
        if not _is_verified_urlhaus(record):
            excluded["unverified_source"] += 1
            continue
        text = _record_text(record)
        if not text:
            excluded["empty_description"] += 1
            continue
        identity = f"urlhaus:{record.get('externalId', record.get('external_id'))}"
        text_hash = hashlib.sha256(text.casefold().encode("utf-8")).hexdigest()
        if identity in seen_identity:
            excluded["duplicate_external_id"] += 1
            continue
        if text_hash in seen_text:
            excluded["duplicate_text"] += 1
            continue
        seen_identity.add(identity)
        seen_text.add(text_hash)
        observed = next((_parse_date(record.get(field)) for field in ("detectionDate", "detectedAt", "observedAt", "createdAt", "updatedAt") if _parse_date(record.get(field))), None)
        unique.append({"id": record.get("id") or identity, "text": text, "observed": observed, "external_id": record.get("externalId", record.get("external_id"))})
    return unique, excluded


def _topic_terms(vectorizer, components, limit=8):
    names = vectorizer.get_feature_names_out()
    return [[str(names[index]) for index in component.argsort()[-limit:][::-1]] for component in components]


def _trend(assignments, documents, topic_id):
    dated = [(doc["observed"], assignment) for doc, assignment in zip(documents, assignments) if doc["observed"] and assignment == topic_id]
    if len(dated) < 3:
        return {"status": "insufficient_time_points", "direction": "unavailable", "slope": None, "time_series": []}
    counts = defaultdict(int)
    for date, _ in dated:
        counts[date.strftime("%Y-%m-%d")] += 1
    series = sorted(counts.items())
    if len(series) < 3:
        return {"status": "insufficient_time_points", "direction": "unavailable", "slope": None, "time_series": [{"date": date, "count": count} for date, count in series]}
    values = np.array([count for _, count in series], dtype=float)
    slope = float(np.polyfit(np.arange(len(values)), values, 1)[0])
    direction = "increasing" if slope > 0.05 else "decreasing" if slope < -0.05 else "stable"
    return {"status": "observed", "direction": direction, "slope": round(slope, 4), "time_series": [{"date": date, "count": count} for date, count in series]}


def _model_result(name, vectorizer, components, matrix, documents):
    transformed = matrix if name == "NMF" else matrix
    assignments = transformed.argmax(axis=1).tolist()
    terms = _topic_terms(vectorizer, components)
    topics = []
    for topic_id, words in enumerate(terms):
        topic_documents = sum(assignment == topic_id for assignment in assignments)
        topics.append({"topic_id": topic_id, "terms": words, "document_count": topic_documents, "trend": _trend(assignments, documents, topic_id)})
    return {"model": name, "topic_count": len(terms), "topics": topics}


def analyze_emerging_documents(documents):
    if not isinstance(documents, list):
        raise ValueError("documents must be a list")
    prepared, excluded = _prepare_documents(documents[:MAX_DOCUMENTS])
    if len(prepared) < MIN_DOCUMENTS:
        return {"analysis_status": "insufficient_data", "reason": f"At least {MIN_DOCUMENTS} unique verified URLhaus descriptions are required; {len(prepared)} were available.", "documents_received": len(documents), "documents_analyzed": len(prepared), "excluded_records": dict(excluded), "models": [], "potential_increasing_topics": []}

    texts = [doc["text"] for doc in prepared]
    topic_count = min(TOPIC_COUNT, max(2, len(prepared) // 20))
    count_vectorizer = CountVectorizer(preprocessor=clean_for_tfidf, ngram_range=(1, 2), min_df=2, max_df=0.95)
    tfidf_vectorizer = TfidfVectorizer(preprocessor=clean_for_tfidf, ngram_range=(1, 2), min_df=2, max_df=0.95)
    try:
        count_matrix = count_vectorizer.fit_transform(texts)
        tfidf_matrix = tfidf_vectorizer.fit_transform(texts)
        if count_matrix.shape[1] < 2 or tfidf_matrix.shape[1] < 2:
            return {"analysis_status": "insufficient_text", "reason": "Verified descriptions do not contain enough repeated terms for topic modelling.", "documents_received": len(documents), "documents_analyzed": len(prepared), "excluded_records": dict(excluded), "models": [], "potential_increasing_topics": []}
        lda = LatentDirichletAllocation(n_components=topic_count, random_state=42, learning_method="batch", max_iter=30).fit(count_matrix)
        nmf = NMF(n_components=topic_count, init="nndsvda", random_state=42, max_iter=400).fit(tfidf_matrix)
        lda_assignments = lda.transform(count_matrix)
        nmf_assignments = nmf.transform(tfidf_matrix)
    except ValueError as error:
        raise EmergingAnalysisError("Topic modelling could not be performed on the verified descriptions.") from error

    models = [
        _model_result("LDA", count_vectorizer, lda.components_, lda_assignments, prepared),
        _model_result("NMF", tfidf_vectorizer, nmf.components_, nmf_assignments, prepared),
    ]
    signals = []
    for model in models:
        for topic in model["topics"]:
            if topic["trend"]["direction"] == "increasing":
                signals.append({"model": model["model"], "topic_id": topic["topic_id"], "terms": topic["terms"], "slope": topic["trend"]["slope"], "status": "potential_increase"})
    signals.sort(key=lambda signal: signal["slope"], reverse=True)
    return {"analysis_status": "available", "documents_received": len(documents), "documents_analyzed": len(prepared), "excluded_records": dict(excluded), "models": models, "potential_increasing_topics": signals[:10], "limitations": ["Topics are unsupervised language patterns, not confirmed attacks or attribution.", "Only verified URLhaus records with usable descriptions were analyzed.", "Topic trends are descriptive and depend on the available observation dates."]}

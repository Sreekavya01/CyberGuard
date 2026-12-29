"""Inference boundary for the isolated Phishing-vs-Spam experiment."""

from pathlib import Path

import joblib

from app.config import settings
from app.preprocessing.text_cleaner import clean_text


EXPERIMENTAL_LABELS = ("Phishing", "Spam")
# The binary model is only trained on Phishing and Spam.  A wider margin is
# required before treating an out-of-domain message as one of those labels.
ABSTAIN_MARGIN = 0.50


class ExperimentalModelError(RuntimeError):
    """Raised when the experimental artifact cannot safely be used."""


class ExperimentalClassificationService:
    def __init__(self, model_path=None):
        self.model_path = Path(model_path or settings.experimental_model_artifact_file())
        self._bundle = None

    def _load(self):
        if not self.model_path.is_file():
            raise FileNotFoundError(
                f"The experimental Phishing/Spam model artifact is unavailable at {self.model_path}."
            )
        try:
            bundle = joblib.load(self.model_path)
        except Exception as error:
            raise ExperimentalModelError("The experimental model artifact could not be loaded safely.") from error
        if not isinstance(bundle, dict) or "pipeline" not in bundle or "labels" not in bundle:
            raise ExperimentalModelError("The experimental model artifact has an invalid format.")
        if tuple(bundle["labels"]) != EXPERIMENTAL_LABELS:
            raise ExperimentalModelError("The experimental model is not restricted to Phishing and Spam.")
        if not callable(getattr(bundle["pipeline"], "predict", None)):
            raise ExperimentalModelError("The experimental model does not contain a usable pipeline.")
        self._bundle = bundle

    def classify(self, text):
        cleaned = clean_text(text)
        if not cleaned:
            raise ValueError("text must contain at least one non-whitespace character")
        if self._bundle is None:
            self._load()
        try:
            category = self._bundle["pipeline"].predict([cleaned])[0]
            decision = self._bundle["pipeline"].decision_function([cleaned])
        except Exception as error:
            raise ExperimentalModelError("The experimental model could not classify this text safely.") from error
        if category not in EXPERIMENTAL_LABELS:
            raise ExperimentalModelError("The experimental model returned an unsupported category.")
        try:
            margin = abs(float(decision[0]))
        except (TypeError, ValueError, IndexError) as error:
            raise ExperimentalModelError("The experimental model did not provide a usable decision margin.") from error
        if margin < ABSTAIN_MARGIN:
            return {
                "category": "Unknown/Abstain",
                "model_name": "Experimental Phishing-Spam TF-IDF LinearSVC",
                "supported_categories": ["Phishing", "Spam", "Unknown/Abstain"],
                "confidence_supported": False,
                "experimental": True,
                "abstained": True,
            }
        return {
            "category": category,
            "model_name": "Experimental Phishing-Spam TF-IDF LinearSVC",
            "supported_categories": [*EXPERIMENTAL_LABELS, "Unknown/Abstain"],
            "confidence_supported": False,
            "experimental": True,
            "abstained": False,
        }

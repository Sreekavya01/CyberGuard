from app.config import settings
from app.classification.labels import canonicalize_category
from app.models.registry import ModelRegistry
from app.preprocessing.text_cleaner import clean_text


class ModelConfigurationError(RuntimeError):
    """Raised when a persisted model cannot safely produce a supported category."""


class ThreatClassificationService:
    """Prediction boundary backed only by a trained, persisted model artifact."""

    def __init__(self, registry=None):
        self.registry = registry or ModelRegistry(settings.model_artifact_file())

    def classify(self, text: str):
        cleaned = clean_text(text)
        if not cleaned:
            raise ValueError("text must contain at least one non-whitespace character")
        try:
            predicted_category = self.registry.predict(cleaned)
        except FileNotFoundError:
            raise
        except ValueError as error:
            raise ModelConfigurationError("The trained model artifact could not classify this text safely.") from error
        category = canonicalize_category(predicted_category)
        if category is None:
            raise ModelConfigurationError("The trained model returned an unsupported threat category.")
        return {"text": cleaned, "category": category, "model_loaded": self.registry.is_loaded}

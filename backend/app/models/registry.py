from pathlib import Path

import joblib

from app.classification.labels import THREAT_CATEGORIES


class ModelRegistry:
    """Loads a validated joblib artifact without inventing a fallback model."""

    def __init__(self, model_path=None):
        self.model_path = model_path
        self.model = None
        self.labels = ()

    @property
    def is_loaded(self):
        return self.model is not None

    def load(self):
        if not self.model_path:
            raise FileNotFoundError("No model artifact path was configured.")
        path = Path(self.model_path)
        if not path.is_file():
            raise FileNotFoundError(
                f"No trained model artifact was found at {path}. Train a model with scripts/train_classifier.py first."
            )
        bundle = joblib.load(path)
        if not isinstance(bundle, dict) or "pipeline" not in bundle or "labels" not in bundle:
            raise ValueError("The model artifact is invalid. Expected a pipeline and labels bundle.")
        if not isinstance(bundle["labels"], (list, tuple)) or tuple(bundle["labels"]) != THREAT_CATEGORIES:
            raise ValueError("The model artifact does not use the four supported CyberGuard categories.")
        if not callable(getattr(bundle["pipeline"], "predict", None)):
            raise ValueError("The model artifact does not contain a usable prediction pipeline.")
        self.model = bundle["pipeline"]
        self.labels = tuple(bundle["labels"])
        return self.model

    def predict(self, text):
        if not self.is_loaded:
            self.load()
        return self.model.predict([text])[0]

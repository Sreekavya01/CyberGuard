"""Inference boundary for the separately trained network threat models."""

from pathlib import Path

import joblib
import pandas as pd

from app.config import settings


NETWORK_MODEL_PATHS = {
    "Botnets": settings.botnet_model_artifact_file,
}


class NetworkModelError(RuntimeError):
    """Raised when a network model is unavailable or invalid."""


class NetworkClassificationService:
    def __init__(self, category, model_path=None):
        if category not in NETWORK_MODEL_PATHS:
            raise ValueError("category must be Botnets")
        self.category = category
        self.model_path = Path(model_path or NETWORK_MODEL_PATHS[category]())
        self._bundle = None

    def _load(self):
        if not self.model_path.is_file():
            raise FileNotFoundError(f"The {self.category} network model is unavailable at {self.model_path}.")
        try:
            bundle = joblib.load(self.model_path)
        except Exception as error:
            raise NetworkModelError("The network model artifact could not be loaded safely.") from error
        if not isinstance(bundle, dict) or not callable(getattr(bundle.get("pipeline"), "predict", None)):
            raise NetworkModelError("The network model artifact has an invalid format.")
        if tuple(bundle.get("labels", ())) != ("Benign", self.category):
            raise NetworkModelError("The network model artifact has unsupported labels.")
        self._bundle = bundle

    def classify(self, features):
        if not isinstance(features, dict) or not features:
            raise ValueError("features must be a non-empty object")
        if self._bundle is None:
            self._load()
        try:
            prediction = self._bundle["pipeline"].predict(pd.DataFrame([features]))[0]
        except Exception as error:
            raise NetworkModelError("The network model could not classify these features safely.") from error
        if prediction not in ("Benign", self.category):
            raise NetworkModelError("The network model returned an unsupported category.")
        return {
            "category": prediction,
            "model_name": self._bundle.get("model_name", f"{self.category} network classifier"),
            "model_type": "network_flow",
            "trained_at": self._bundle.get("trained_at"),
            "confidence_supported": False,
        }

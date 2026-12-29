"""Inference boundary for the separately trained MLRan ransomware model."""
from pathlib import Path

import joblib
import pandas as pd

from app.config import settings


class RansomwareModelError(RuntimeError):
    """Raised when the ransomware artifact is unavailable or invalid."""


class RansomwareClassificationService:
    def __init__(self, model_path=None):
        self.model_path = Path(model_path or settings.ransomware_model_artifact_file())
        self._bundle = None

    def _load(self):
        if not self.model_path.is_file():
            raise FileNotFoundError(f"The Ransomware behavioral model is unavailable at {self.model_path}.")
        try:
            bundle = joblib.load(self.model_path)
        except Exception as error:
            raise RansomwareModelError("The Ransomware model artifact could not be loaded safely.") from error
        if not isinstance(bundle, dict) or not callable(getattr(bundle.get("pipeline"), "predict", None)):
            raise RansomwareModelError("The Ransomware model artifact has an invalid format.")
        if tuple(bundle.get("labels", ())) != ("Benign", "Ransomware"):
            raise RansomwareModelError("The Ransomware model artifact has unsupported labels.")
        feature_columns = bundle.get("feature_columns")
        if not isinstance(feature_columns, list) or not feature_columns:
            raise RansomwareModelError("The Ransomware model artifact has no feature schema.")
        self._bundle = bundle

    def classify(self, features):
        if not isinstance(features, dict) or not features:
            raise ValueError("features must be a non-empty object")
        if self._bundle is None:
            self._load()
        columns = self._bundle["feature_columns"]
        missing = [column for column in columns if column not in features]
        if missing:
            raise ValueError(f"features is missing required fields: {', '.join(missing[:10])}")
        try:
            row = pd.DataFrame([{column: features[column] for column in columns}])
            row = row.apply(pd.to_numeric, errors="coerce")
            if row.isna().all(axis=None):
                raise ValueError("features must contain numeric behavioral values")
            prediction = int(self._bundle["pipeline"].predict(row)[0])
            confidence = None
            if callable(getattr(self._bundle["pipeline"], "predict_proba", None)):
                confidence = float(self._bundle["pipeline"].predict_proba(row)[0][prediction])
        except ValueError:
            raise
        except Exception as error:
            raise RansomwareModelError("The Ransomware model could not classify these features safely.") from error
        if prediction not in (0, 1):
            raise RansomwareModelError("The Ransomware model returned an unsupported category.")
        threshold = float(self._bundle.get("threshold", 0.70))
        category = self._bundle["labels"][prediction]
        if confidence is not None and confidence < threshold:
            category = "Unknown"
        return {
            "category": category,
            "model_name": self._bundle.get("model_name", "MLRan ransomware behavioral classifier"),
            "model_type": "behavioral_numerical",
            "confidence": confidence,
            "confidence_supported": confidence is not None,
            "trained_at": self._bundle.get("trained_at"),
        }

"""Prepare and train the Botnets network model."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, precision_recall_fscore_support
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler


BACKEND_ROOT = Path(__file__).resolve().parents[1]
LABELS = {"Botnets": ("Benign", "Botnets")}


def _build_pipeline(frame, target_column, categorical):
    feature_columns = [column for column in frame.columns if column != target_column]
    numeric = [column for column in feature_columns if column not in categorical]
    preprocessor = ColumnTransformer([
        ("numeric", Pipeline([( "impute", SimpleImputer(strategy="median")), ("scale", StandardScaler())]), numeric),
        ("categorical", Pipeline([( "impute", SimpleImputer(strategy="most_frequent")), ("onehot", OneHotEncoder(handle_unknown="ignore", sparse_output=False))]), categorical),
    ])
    pipeline = Pipeline([
        ("preprocess", preprocessor),
        ("classifier", RandomForestClassifier(n_estimators=120, class_weight="balanced", random_state=42, n_jobs=1)),
    ])
    return pipeline, feature_columns


def load_botnet(path, max_rows_per_class=60000):
    columns = ["StartTime", "Dur", "Proto", "Dir", "State", "sTos", "dTos", "TotPkts", "TotBytes", "SrcBytes", "Label"]
    raw = pd.read_csv(path, usecols=columns)
    raw["Label"] = raw["Label"].astype(str)
    raw = raw[raw["Label"].str.startswith(("flow=From-Botnet", "flow=From-Normal"))].copy()
    raw["target"] = np.where(raw["Label"].str.startswith("flow=From-Botnet"), "Botnets", "Benign")
    raw["StartTime"] = pd.to_datetime(raw["StartTime"], errors="coerce")
    raw = raw.dropna(subset=["StartTime", "target"]).sort_values("StartTime").drop_duplicates()
    parts = []
    for label in ("Benign", "Botnets"):
        part = raw[raw["target"] == label]
        if len(part) > max_rows_per_class:
            part = part.iloc[np.linspace(0, len(part) - 1, max_rows_per_class).astype(int)]
        parts.append(part)
    frame = pd.concat(parts, ignore_index=True).sort_values("StartTime").reset_index(drop=True)
    frame = frame.rename(columns={"Proto": "protocol", "Dir": "direction", "State": "state"})
    frame = frame.drop(columns=["StartTime", "Label"])
    return frame, {
        "source": str(path), "raw_rows": int(len(raw)), "clean_rows": int(len(frame)),
        "deduplicated": True, "label_basis": "CTU-13 official From-Botnet vs From-Normal flows",
        "split": "chronological 80/20", "max_rows_per_class": max_rows_per_class,
    }


def train(category, frame, dataset_report, report_dir=None, artifact_dir=None):
    target_column = "target"
    target = frame[target_column]
    features = frame.drop(columns=[target_column])
    categorical = [column for column in features.columns if features[column].dtype == "object"]
    pipeline, feature_columns = _build_pipeline(frame, target_column, categorical)
    split_point = max(1, int(len(frame) * 0.8))
    train_idx, test_idx = np.arange(split_point), np.arange(split_point, len(frame))
    pipeline.fit(features.iloc[train_idx], target.iloc[train_idx])
    predictions = pipeline.predict(features.iloc[test_idx])
    labels = list(LABELS[category])
    precision, recall, f1, _ = precision_recall_fscore_support(target.iloc[test_idx], predictions, labels=labels, average="macro", zero_division=0)
    metrics = {
        "accuracy": float(accuracy_score(target.iloc[test_idx], predictions)),
        "precision_macro": float(precision), "recall_macro": float(recall), "f1_macro": float(f1),
        "classification_report": classification_report(target.iloc[test_idx], predictions, labels=labels, output_dict=True, zero_division=0),
        "confusion_matrix": confusion_matrix(target.iloc[test_idx], predictions, labels=labels).tolist(),
        "labels": labels, "train_rows": int(len(train_idx)), "test_rows": int(len(test_idx)),
        "feature_columns": feature_columns,
    }
    trained_at = datetime.now(timezone.utc).isoformat()
    report_dir = Path(report_dir or BACKEND_ROOT / "data" / "reports")
    artifact_dir = Path(artifact_dir or BACKEND_ROOT / "artifacts")
    report_dir.mkdir(parents=True, exist_ok=True)
    artifact_dir.mkdir(parents=True, exist_ok=True)
    artifact_path = artifact_dir / "botnets_network.joblib"
    report = {"category": category, "artifact": str(artifact_path), "trained_at": trained_at, "dataset": dataset_report, "metrics": metrics}
    joblib.dump({"pipeline": pipeline, "labels": labels, "model_name": f"{category} network RandomForest", "trained_at": trained_at, "metrics": metrics, "dataset_report": dataset_report}, artifact_path)
    (report_dir / f"{category.lower()}_training_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    markdown = [
        f"# CyberGuard {category} training and evaluation", "", "- Status: trained",
        f"- Artifact: `{artifact_path}`", f"- Dataset: `{dataset_report['source']}`",
        f"- Rows used: {dataset_report['clean_rows']}", f"- Split: {dataset_report['split']}", "",
        "## Metrics", "", f"- Accuracy: {metrics['accuracy']:.6f}",
        f"- Precision (macro): {metrics['precision_macro']:.6f}",
        f"- Recall (macro): {metrics['recall_macro']:.6f}", f"- F1 (macro): {metrics['f1_macro']:.6f}", "",
        f"- Labels: {', '.join(labels)}", f"- Confusion matrix: `{metrics['confusion_matrix']}`", "",
        "The artifact stores the fitted preprocessing pipeline and evaluation metadata.",
    ]
    (report_dir / f"{category.lower()}_training_report.md").write_text("\n".join(markdown) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--botnet", type=Path, default=BACKEND_ROOT / "data/raw/ctu13_botnet42.binetflow")
    args = parser.parse_args()
    botnet, botnet_report = load_botnet(args.botnet)
    reports = [train("Botnets", botnet, botnet_report)]
    print(json.dumps(reports, indent=2))


if __name__ == "__main__":
    main()

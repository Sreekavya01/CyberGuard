"""Train the CyberGuard ransomware detector from the published MLRan features.

This script never touches the five existing category artifacts. It uses MLRan's
published split, removes duplicated hashes/features before fitting, compares
several numerical classifiers, and writes one new artifact plus reports.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler


ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data" / "ransomware" / "mlran"
ARTIFACT = ROOT / "artifacts" / "ransomware_behavioral.joblib"
REPORT_JSON = ROOT / "data" / "reports" / "ransomware_training_report.json"
REPORT_MD = ROOT / "data" / "reports" / "ransomware_training_report.md"


def metrics(y_true, y_pred):
    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "confusion_matrix": confusion_matrix(y_true, y_pred, labels=[0, 1]).tolist(),
        "classification_report": classification_report(y_true, y_pred, labels=[0, 1], target_names=["Benign", "Ransomware"], output_dict=True, zero_division=0),
    }


def feature_hash(frame):
    return pd.util.hash_pandas_object(frame, index=False)


def load_clean_data():
    train = pd.read_csv(DATA / "MLRan_X_train_RFE.csv")
    test = pd.read_csv(DATA / "MLRan_X_test_RFE.csv")
    metadata = pd.read_csv(DATA / "mlran_dataset_metadata.csv", usecols=["sample_id", "sha256", "sample_type", "ransomware_family", "first_submission_date_year"])
    by_id = metadata.set_index("sample_id")

    # sample_type is the published binary label: 0 goodware, 1 ransomware.
    for frame in (train, test):
        frame["label"] = frame["sample_type"].astype(int)
    # Remove repeated SHA records deterministically, retaining the first ID.
    all_ids = pd.concat([train[["sample_id"]], test[["sample_id"]]], ignore_index=True)
    all_ids["sha256"] = all_ids.sample_id.map(by_id.sha256)
    duplicate_sha = set(all_ids.loc[all_ids.sha256.duplicated(keep="first"), "sample_id"])
    train = train[~train.sample_id.isin(duplicate_sha)].copy()
    test = test[~test.sample_id.isin(duplicate_sha)].copy()
    feature_columns = [c for c in train.columns if c not in {"sample_id", "sample_type", "family_label", "type_label", "label"}]

    # Remove exact feature duplicates globally. This prevents a duplicate from
    # surviving in both published partitions or being counted repeatedly.
    seen = set()
    keep_train = []
    for index, row in train[feature_columns].iterrows():
        key = hashlib.sha256(np.asarray(row, dtype=np.float64).tobytes()).hexdigest()
        if key not in seen:
            seen.add(key)
            keep_train.append(index)
    train = train.loc[keep_train].copy()
    keep_test = []
    for index, row in test[feature_columns].iterrows():
        key = hashlib.sha256(np.asarray(row, dtype=np.float64).tobytes()).hexdigest()
        if key not in seen:
            seen.add(key)
            keep_test.append(index)
    test = test.loc[keep_test].copy()
    return train, test, feature_columns, len(duplicate_sha)


def main():
    global DATA
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", type=Path, default=DATA)
    args = parser.parse_args()
    DATA = args.data_dir.resolve()
    train, test, feature_columns, duplicate_sha_count = load_clean_data()
    family_overlap = len(set(train.loc[train.label == 1, "family_label"]) & set(test.loc[test.label == 1, "family_label"]))
    x = train[feature_columns].replace([np.inf, -np.inf], np.nan)
    y = train.label
    x_test = test[feature_columns].replace([np.inf, -np.inf], np.nan)
    y_test = test.label
    x_train, x_val, y_train, y_val = train_test_split(x, y, test_size=0.2, random_state=42, stratify=y)

    candidates = {
        "logistic_regression": Pipeline([("imputer", SimpleImputer(strategy="median")), ("scale", StandardScaler()), ("classifier", LogisticRegression(max_iter=2000, class_weight="balanced", random_state=42))]),
        "random_forest": Pipeline([("imputer", SimpleImputer(strategy="median")), ("classifier", RandomForestClassifier(n_estimators=300, random_state=42, n_jobs=1, class_weight="balanced_subsample"))]),
    }
    validation = {}
    for name, pipeline in candidates.items():
        pipeline.fit(x_train, y_train)
        validation[name] = metrics(y_val, pipeline.predict(x_val))
    selected_name = max(validation, key=lambda name: (validation[name]["f1"], validation[name]["recall"], validation[name]["precision"]))
    selected = candidates[selected_name]
    selected.fit(x, y)
    test_metrics = metrics(y_test, selected.predict(x_test))
    report = {
        "status": "trained",
        "dataset": "MLRan",
        "dataset_version": "public GitHub HEAD inspected 2026-12-11",
        "source": "https://github.com/jeevan-samagar/MLRan",
        "license": "MIT repository license; cite Onwuegbuche et al. (2025), MLRan",
        "feature_count": len(feature_columns),
        "train_rows_after_cleaning": int(len(train)),
        "test_rows_after_cleaning": int(len(test)),
        "class_counts_train": {str(k): int(v) for k, v in y.value_counts().sort_index().items()},
        "class_counts_test": {str(k): int(v) for k, v in y_test.value_counts().sort_index().items()},
        "duplicate_sha_rows_removed": duplicate_sha_count,
        "ransomware_family_overlap_between_published_partitions": family_overlap,
        "split": "published MLRan train/test split; stratified 80/20 validation from cleaned training partition",
        "validation": validation,
        "selected_model": selected_name,
        "test": test_metrics,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    ARTIFACT.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"pipeline": selected, "labels": ["Benign", "Ransomware"], "feature_columns": feature_columns, "model_name": f"MLRan {selected_name} ransomware behavioral classifier", "model_type": "behavioral_numerical", "threshold": 0.70, "metrics": {"accuracy": test_metrics["accuracy"], "precision": test_metrics["precision"], "recall": test_metrics["recall"], "f1": test_metrics["f1"]}, "trained_at": report["trained_at"]}, ARTIFACT)
    REPORT_JSON.parent.mkdir(parents=True, exist_ok=True)
    REPORT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    REPORT_MD.write_text("# CyberGuard Ransomware training and evaluation\n\n" + json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

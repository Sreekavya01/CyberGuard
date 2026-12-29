"""Train an isolated experimental Phishing-vs-Spam text classifier.

This is deliberately separate from the four-category CyberGuard trainer and
live model registry. It uses only approved records already present in the
prepared master CSV, performs its own leakage checks, and never changes source
datasets or the production taxonomy.
"""

import argparse
import csv
import hashlib
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

BACKEND_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_ROOT))
from app.preprocessing.text_cleaner import clean_for_tfidf, clean_text

LABELS = ("Phishing", "Spam")


def _hash(text):
    return hashlib.sha256(text.casefold().encode("utf-8")).hexdigest()


def _near_duplicate_pairs(rows):
    buckets = defaultdict(list)
    for index, row in enumerate(rows):
        text = row["text"].casefold()
        buckets[(row["category"], len(text) // 200, text[:80])].append(index)
    pairs = []
    for bucket in buckets.values():
        for offset, left in enumerate(bucket):
            for right in bucket[offset + 1:]:
                left_words = set(rows[left]["text"].casefold().split())
                right_words = set(rows[right]["text"].casefold().split())
                union = left_words | right_words
                if len(rows[left]["text"]) >= 80 and union and len(left_words & right_words) / len(union) >= 0.98:
                    pairs.append((left, right))
    return pairs


def _write_report(path, report):
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")


def run_experiment(input_csv, artifact_path, report_json, report_markdown, test_size=0.2, random_state=42):
    frame = pd.read_csv(input_csv, dtype=object, keep_default_na=False)
    required = {"record_id", "text", "category", "source", "content_hash", "review_status"}
    missing = sorted(required - set(frame.columns))
    if missing:
        raise ValueError(f"Prepared master CSV is missing required columns: {', '.join(missing)}")

    source_rows = frame[frame["category"].isin(LABELS) & (frame["review_status"] == "approved")].copy()
    before = len(source_rows)
    source_rows["text"] = source_rows["text"].map(lambda value: clean_text(str(value)))
    empty_removed = int((source_rows["text"] == "").sum())
    source_rows = source_rows[source_rows["text"] != ""].copy()
    source_rows["experiment_hash"] = source_rows["text"].map(_hash)
    duplicate_mask = source_rows.duplicated("experiment_hash", keep="first")
    exact_duplicates_removed = int(duplicate_mask.sum())
    source_rows = source_rows[~duplicate_mask].copy()

    records = source_rows[["record_id", "text", "category", "source", "experiment_hash"]].to_dict("records")
    near_pairs = _near_duplicate_pairs(records)
    near_duplicate_ids = set()
    for left, right in near_pairs:
        # Keep the first deterministic record and remove the later near-duplicate.
        near_duplicate_ids.add(records[right]["record_id"])
    if near_duplicate_ids:
        source_rows = source_rows[~source_rows["record_id"].isin(near_duplicate_ids)].copy()

    if set(source_rows["category"]) != set(LABELS):
        raise ValueError("Both Phishing and Spam must remain after validation and deduplication.")
    if source_rows["category"].value_counts().min() < 2:
        raise ValueError("Each experimental category needs at least two records.")

    x_train, x_test, y_train, y_test, id_train, id_test = train_test_split(
        source_rows["text"].tolist(),
        source_rows["category"].tolist(),
        source_rows["record_id"].tolist(),
        test_size=test_size,
        random_state=random_state,
        stratify=source_rows["category"].tolist(),
    )
    pipeline = Pipeline([
        ("tfidf", TfidfVectorizer(preprocessor=clean_for_tfidf, ngram_range=(1, 2), sublinear_tf=True, min_df=1)),
        ("classifier", LinearSVC(C=1.0)),
    ])
    pipeline.fit(x_train, y_train)
    predictions = pipeline.predict(x_test)
    precision, recall, f1, _ = precision_recall_fscore_support(y_test, predictions, labels=list(LABELS), average="macro", zero_division=0)
    class_report = classification_report(y_test, predictions, labels=list(LABELS), target_names=list(LABELS), output_dict=True, zero_division=0)
    matrix = confusion_matrix(y_test, predictions, labels=list(LABELS)).tolist()

    metrics = {
        "accuracy": float(accuracy_score(y_test, predictions)),
        "precision_macro": float(precision),
        "recall_macro": float(recall),
        "f1_macro": float(f1),
        "classification_report": class_report,
        "confusion_matrix": matrix,
        "confusion_matrix_labels": list(LABELS),
        "test_rows": len(y_test),
    }
    counts = Counter(source_rows["category"])
    source_counts = {label: dict(Counter(source_rows[source_rows["category"] == label]["source"])) for label in LABELS}
    report = {
        "experiment": "phishing_vs_spam_tfidf_linearsvc",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "input_csv": str(Path(input_csv).resolve()),
        "artifact_path": str(Path(artifact_path).resolve()),
        "labels": list(LABELS),
        "algorithm": "TF-IDF (unigrams/bigrams, sublinear_tf=True) + LinearSVC(C=1.0)",
        "split": {"test_size": test_size, "random_state": random_state, "stratified": True, "train_rows": len(y_train), "test_rows": len(y_test)},
        "records": {"approved_candidates_before_cleaning": before, "empty_text_removed": empty_removed, "exact_duplicates_removed": exact_duplicates_removed, "near_duplicate_pairs": len(near_pairs), "near_duplicate_records_removed": len(near_duplicate_ids), "final_rows": len(source_rows), "category_counts": dict(counts), "source_counts": source_counts},
        "metrics": metrics,
        "split_record_hashes": {"train": [_hash(record_id) for record_id in id_train], "test": [_hash(record_id) for record_id in id_test]},
        "limitations": [
            "This is an experimental binary classifier and is not connected to the live Flask API or frontend.",
            "Phishing records come from the Nazario corpus while Spam records come from the UCI SMS Spam Collection; source identity is therefore correlated with the label.",
            "The evaluation is an in-distribution random stratified split, not an independent time-, campaign-, sender-, or source-held-out test.",
            "The class boundary may reflect writing format, channel, era, and corpus-specific artifacts rather than general threat semantics.",
            "The result must not be interpreted as production readiness or as performance for Malware/Ransomware classification.",
        ],
        "production_model_updated": False,
        "training_started_for_four_category_model": False,
    }
    output_artifact = Path(artifact_path)
    output_artifact.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"pipeline": pipeline, "labels": list(LABELS), "experiment": report["experiment"], "metrics": metrics, "production_model": False}, output_artifact)
    _write_report(Path(report_json), report)
    markdown = [
        "# Experimental Phishing-vs-Spam Classifier Evaluation",
        "",
        "This artifact is isolated from the four-category CyberGuard production model and is not connected to Flask or the frontend.",
        "",
        "## Dataset and split",
        "",
        f"- Final records: **{len(source_rows)}** ({counts['Phishing']} Phishing, {counts['Spam']} Spam).",
        f"- Exact duplicates removed: **{exact_duplicates_removed}**.",
        f"- Near-duplicate pairs detected: **{len(near_pairs)}**; records removed: **{len(near_duplicate_ids)}**.",
        f"- Stratified split: **{len(y_train)}** train / **{len(y_test)}** test, random state `{random_state}`.",
        "",
        "## Metrics",
        "",
        f"- Accuracy: **{metrics['accuracy']:.4f}**",
        f"- Macro precision: **{metrics['precision_macro']:.4f}**",
        f"- Macro recall: **{metrics['recall_macro']:.4f}**",
        f"- Macro F1: **{metrics['f1_macro']:.4f}**",
        "",
        "Confusion matrix label order: `Phishing`, `Spam`.",
        "",
        "```text",
        json.dumps(matrix),
        "```",
        "",
        "## Limitations",
        "",
        "- Phishing and Spam originate from different datasets, so source/channel/style artifacts may be predictive of the label.",
        "- The random split is not source-, campaign-, sender-, or time-held-out.",
        "- This is not production-ready and does not classify Malware or Ransomware.",
        "- The artifact is not loaded by the live model registry.",
    ]
    Path(report_markdown).write_text("\n".join(markdown) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description="Train isolated experimental Phishing-vs-Spam TF-IDF + LinearSVC classifier.")
    parser.add_argument("--input", type=Path, default=BACKEND_ROOT / "data" / "prepared" / "threat_text_master.csv")
    parser.add_argument("--artifact", type=Path, default=BACKEND_ROOT / "artifacts" / "experimental_phishing_spam_linear_svc.joblib")
    parser.add_argument("--report-json", type=Path, default=BACKEND_ROOT / "data" / "experimental_phishing_spam_evaluation.json")
    parser.add_argument("--report-markdown", type=Path, default=BACKEND_ROOT / "data" / "experimental_phishing_spam_evaluation.md")
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--random-state", type=int, default=42)
    args = parser.parse_args()
    report = run_experiment(args.input, args.artifact, args.report_json, args.report_markdown, args.test_size, args.random_state)
    print(json.dumps({"artifact_path": report["artifact_path"], "report_json": str(args.report_json.resolve()), "report_markdown": str(args.report_markdown.resolve()), "metrics": report["metrics"], "training_started_for_four_category_model": False}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

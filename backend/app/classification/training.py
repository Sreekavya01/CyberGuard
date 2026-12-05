from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

from app.classification.dataset import DatasetBundle, load_dataset
from app.classification.labels import THREAT_CATEGORIES
from app.preprocessing.text_cleaner import clean_for_tfidf


@dataclass(frozen=True)
class TrainingResult:
    artifact_path: str
    dataset_report: dict
    metrics: dict


def _report_to_dict(report):
    return {
        "source": report.source,
        "total_rows": report.total_rows,
        "valid_rows": report.valid_rows,
        "dropped_missing_rows": report.dropped_missing_rows,
        "dropped_invalid_category_rows": report.dropped_invalid_category_rows,
        "invalid_categories": list(report.invalid_categories),
    }


def train_classifier(
    csv_path,
    artifact_path,
    text_column="text",
    category_column="category",
    test_size=0.2,
    random_state=42,
    require_all_categories=True,
):
    dataset: DatasetBundle = load_dataset(
        csv_path,
        text_column,
        category_column,
        require_all_categories=require_all_categories,
    )
    try:
        x_train, x_test, y_train, y_test = train_test_split(
            dataset.texts,
            dataset.categories,
            test_size=test_size,
            random_state=random_state,
            stratify=dataset.categories,
        )
    except ValueError as error:
        raise ValueError(
            "The dataset cannot be stratified into train/test sets. Provide at least two examples per category and enough rows for the requested test size."
        ) from error

    pipeline = Pipeline(
        [
            (
                "tfidf",
                TfidfVectorizer(
                    preprocessor=clean_for_tfidf,
                    ngram_range=(1, 2),
                    sublinear_tf=True,
                    min_df=1,
                ),
            ),
            ("classifier", LinearSVC(C=1.0)),
        ]
    )
    pipeline.fit(x_train, y_train)
    predictions = pipeline.predict(x_test)

    precision, recall, f1, _ = precision_recall_fscore_support(
        y_test,
        predictions,
        labels=list(THREAT_CATEGORIES),
        average="macro",
        zero_division=0,
    )
    report = classification_report(
        y_test,
        predictions,
        labels=list(THREAT_CATEGORIES),
        target_names=list(THREAT_CATEGORIES),
        output_dict=True,
        zero_division=0,
    )
    metrics = {
        "accuracy": float(accuracy_score(y_test, predictions)),
        "precision_macro": float(precision),
        "recall_macro": float(recall),
        "f1_macro": float(f1),
        "classification_report": report,
        "confusion_matrix": confusion_matrix(y_test, predictions, labels=list(THREAT_CATEGORIES)).tolist(),
        "labels": list(THREAT_CATEGORIES),
        "test_rows": len(y_test),
    }

    output_path = Path(artifact_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "pipeline": pipeline,
            "labels": list(THREAT_CATEGORIES),
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "metrics": metrics,
            "dataset_report": _report_to_dict(dataset.report),
        },
        output_path,
    )
    return TrainingResult(str(output_path), _report_to_dict(dataset.report), metrics)

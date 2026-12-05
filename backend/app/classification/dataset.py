from dataclasses import dataclass
from pathlib import Path

import pandas as pd

from app.classification.labels import THREAT_CATEGORIES, canonicalize_category


class DatasetValidationError(ValueError):
    """Raised when a CSV cannot provide a trainable text/category dataset."""


@dataclass(frozen=True)
class DatasetReport:
    source: str
    total_rows: int
    valid_rows: int
    dropped_missing_rows: int
    dropped_invalid_category_rows: int
    invalid_categories: tuple[str, ...]


@dataclass(frozen=True)
class DatasetBundle:
    texts: list[str]
    categories: list[str]
    report: DatasetReport


def load_dataset(csv_path, text_column="text", category_column="category", require_all_categories=False):
    path = Path(csv_path)
    if not path.is_file():
        raise FileNotFoundError(f"Dataset CSV was not found: {path}")

    frame = pd.read_csv(path)
    missing_columns = [column for column in (text_column, category_column) if column not in frame.columns]
    if missing_columns:
        raise DatasetValidationError(
            f"CSV must contain columns {text_column!r} and {category_column!r}; missing: {', '.join(missing_columns)}"
        )

    total_rows = len(frame)
    text_values = frame[text_column].where(frame[text_column].notna(), "").astype(str).str.strip()
    category_values = frame[category_column].where(frame[category_column].notna(), "").astype(str).str.strip()
    missing_mask = (text_values == "") | (category_values == "")

    candidate_frame = pd.DataFrame({"text": text_values, "category": category_values})[~missing_mask].copy()
    original_categories = candidate_frame["category"].copy()
    candidate_frame["category"] = candidate_frame["category"].map(canonicalize_category)
    invalid_mask = candidate_frame["category"].isna()
    invalid_categories = tuple(sorted(set(original_categories[invalid_mask].tolist())))
    clean_frame = candidate_frame[~invalid_mask].copy()

    report = DatasetReport(
        source=str(path),
        total_rows=total_rows,
        valid_rows=len(clean_frame),
        dropped_missing_rows=int(missing_mask.sum()),
        dropped_invalid_category_rows=int(invalid_mask.sum()),
        invalid_categories=invalid_categories,
    )
    if len(clean_frame) < 2:
        raise DatasetValidationError(
            f"Dataset has only {len(clean_frame)} valid row(s) after cleaning; at least two are required. Report: {report}"
        )
    if clean_frame["category"].nunique() < 2:
        raise DatasetValidationError("At least two valid threat categories are required for SVM training.")
    if require_all_categories:
        present_categories = set(clean_frame["category"])
        missing_categories = [category for category in THREAT_CATEGORIES if category not in present_categories]
        if missing_categories:
            raise DatasetValidationError(
                "All six CyberGuard categories are required for the project classifier. "
                f"Missing: {', '.join(missing_categories)}"
            )

    return DatasetBundle(
        texts=clean_frame["text"].tolist(),
        categories=clean_frame["category"].tolist(),
        report=report,
    )

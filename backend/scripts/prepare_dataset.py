"""Combine explicitly labelled cybersecurity text datasets without inventing labels.

The script reads a JSON manifest, validates each source, writes the exact training
schema (text,category), and emits provenance/report sidecars. It never trains a
model and never infers a label from text or keywords.
"""

import argparse
import csv
import hashlib
import json
import sys
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path

import pandas as pd


BACKEND_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_ROOT))

from app.classification.labels import THREAT_CATEGORIES, canonicalize_category


SUPPORTED_FORMATS = {"csv", "tsv", "json", "jsonl"}
EMPTY_LICENSE_VALUES = {"", "unknown", "unspecified", "not specified", "n/a"}


class ManifestValidationError(ValueError):
    """Raised when the acquisition manifest cannot be safely processed."""


def _clean_text(value):
    if value is None:
        return ""
    if isinstance(value, float) and pd.isna(value):
        return ""
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True)
    normalized = unicodedata.normalize("NFKC", str(value))
    return " ".join(normalized.split()).strip()


def _text_hash(text):
    return hashlib.sha256(text.casefold().encode("utf-8")).hexdigest()


def _read_frame(source, path):
    source_format = str(source.get("format") or path.suffix.lstrip(".")).lower()
    if source_format not in SUPPORTED_FORMATS:
        raise ManifestValidationError(
            f"Unsupported format {source_format!r}; use one of {sorted(SUPPORTED_FORMATS)}."
        )

    if source_format in {"csv", "tsv"}:
        delimiter = "\t" if source_format == "tsv" else ","
        header = 0 if source.get("header", "infer") != "none" else None
        names = source.get("column_names") if header is None else None
        if header is None and not isinstance(names, list) or header is None and not names:
            raise ManifestValidationError(
                "A headerless CSV/TSV source must provide a non-empty column_names list."
            )
        return pd.read_csv(
            path,
            sep=delimiter,
            header=header,
            names=names,
            dtype=object,
            keep_default_na=False,
            encoding=source.get("encoding", "utf-8"),
            encoding_errors="replace",
        )

    with path.open("r", encoding=source.get("encoding", "utf-8"), errors="replace") as handle:
        if source_format == "jsonl":
            records = [json.loads(line) for line in handle if line.strip()]
        else:
            records = json.load(handle)
    if isinstance(records, dict):
        records = records.get("records", records.get("data", records))
    if not isinstance(records, list):
        raise ManifestValidationError("JSON/JSONL sources must contain a list of records.")
    return pd.DataFrame(records)


def _validate_source_spec(source):
    required = ("source_id", "path", "source_url", "license", "citation", "text_columns")
    missing = [key for key in required if not source.get(key)]
    if missing:
        raise ManifestValidationError(f"Source is missing required fields: {', '.join(missing)}")
    if str(source["license"]).strip().casefold() in EMPTY_LICENSE_VALUES:
        raise ManifestValidationError(
            f"Source {source['source_id']!r} has no usable license declaration. Review the source terms first."
        )
    if not isinstance(source["text_columns"], list) or not source["text_columns"]:
        raise ManifestValidationError(f"Source {source['source_id']!r} needs a text_columns list.")
    if bool(source.get("fixed_category")) == bool(source.get("category_column")):
        raise ManifestValidationError(
            f"Source {source['source_id']!r} must define exactly one of fixed_category or category_column."
        )
    if source.get("fixed_category") and not canonicalize_category(source["fixed_category"]):
        raise ManifestValidationError(
            f"Source {source['source_id']!r} has an unsupported fixed_category."
        )
    if source.get("fixed_category") and not source.get("label_basis"):
        raise ManifestValidationError(
            f"Source {source['source_id']!r} needs label_basis when using fixed_category."
        )
    if source.get("category_column") and not isinstance(source.get("label_map", {}), dict):
        raise ManifestValidationError(f"Source {source['source_id']!r} label_map must be an object.")


def _explicit_category(source, raw_label):
    if source.get("fixed_category"):
        return canonicalize_category(source["fixed_category"]), "fixed_category"

    label = _clean_text(raw_label)
    label_map = {
        _clean_text(key).casefold(): value for key, value in source.get("label_map", {}).items()
    }
    if label.casefold() in label_map:
        mapped = label_map[label.casefold()]
        if mapped is None or _clean_text(mapped).casefold() in {"exclude", "drop", "ignore"}:
            return None, "explicitly_excluded_label"
        return canonicalize_category(mapped), "explicit_label_map"

    canonical = canonicalize_category(label)
    if canonical:
        return canonical, "canonical_source_label"
    return None, "unmapped_label"


def _source_record_metadata(source, source_row_number, raw_label):
    return {
        "source_id": source["source_id"],
        "source_path": source["path"],
        "source_url": source["source_url"],
        "license": source["license"],
        "citation": source["citation"],
        "source_row": source_row_number,
        "original_label": _clean_text(raw_label),
    }


def prepare_dataset(manifest_path, output_dir):
    manifest_file = Path(manifest_path).resolve()
    if not manifest_file.is_file():
        raise FileNotFoundError(f"Dataset manifest was not found: {manifest_file}")
    with manifest_file.open("r", encoding="utf-8") as handle:
        manifest = json.load(handle)
    sources = manifest.get("sources")
    if not isinstance(sources, list) or not sources:
        raise ManifestValidationError("The manifest must contain a non-empty sources list.")

    candidates = []
    incompatible_sources = []
    source_reports = []

    for source in sources:
        source_id = source.get("source_id", "<unnamed>") if isinstance(source, dict) else "<invalid>"
        source_report = {"source_id": source_id, "status": "incompatible", "records_read": 0}
        try:
            if not isinstance(source, dict):
                raise ManifestValidationError("Source entry must be an object.")
            _validate_source_spec(source)
            source_path = Path(source["path"])
            if not source_path.is_absolute():
                source_path = (manifest_file.parent / source_path).resolve()
            if not source_path.is_file():
                raise FileNotFoundError(f"Source file was not found: {source_path}")
            frame = _read_frame(source, source_path)
            source_report["records_read"] = len(frame)
            missing_columns = [
                column
                for column in source["text_columns"] + ([source["category_column"]] if source.get("category_column") else [])
                if column not in frame.columns
            ]
            if missing_columns:
                raise ManifestValidationError(
                    f"Missing columns: {', '.join(map(str, missing_columns))}"
                )

            accepted = 0
            dropped_empty = 0
            dropped_unmapped = 0
            dropped_excluded = 0
            record_id_column = source.get("record_id_column")
            for row_number, (_, row) in enumerate(frame.iterrows(), start=1):
                text = _clean_text(" ".join(_clean_text(row[column]) for column in source["text_columns"]))
                if not text:
                    dropped_empty += 1
                    continue
                raw_label = source.get("fixed_category") or row[source["category_column"]]
                category, label_basis = _explicit_category(source, raw_label)
                if category is None:
                    if label_basis == "explicitly_excluded_label":
                        dropped_excluded += 1
                    else:
                        dropped_unmapped += 1
                    continue
                if not canonicalize_category(category):
                    dropped_unmapped += 1
                    continue
                metadata = _source_record_metadata(source, row_number, raw_label)
                metadata["record_id"] = _clean_text(row[record_id_column]) if record_id_column else str(row_number)
                metadata["label_basis"] = label_basis
                candidates.append(
                    {
                        "text": text,
                        "category": canonicalize_category(category),
                        "dedup_hash": _text_hash(text),
                        "metadata": metadata,
                    }
                )
                accepted += 1
            source_report.update(
                {
                    "status": "compatible",
                    "accepted_records": accepted,
                    "dropped_empty": dropped_empty,
                    "dropped_unmapped_label": dropped_unmapped,
                    "dropped_explicitly_excluded_label": dropped_excluded,
                }
            )
        except (FileNotFoundError, ManifestValidationError, pd.errors.ParserError) as error:
            source_report["reason"] = str(error)
            incompatible_sources.append(source_report)
        source_reports.append(source_report)

    grouped = defaultdict(list)
    for candidate in candidates:
        grouped[candidate["dedup_hash"]].append(candidate)

    output_rows = []
    provenance_rows = []
    conflicts = []
    duplicate_rows_removed = 0
    for dedup_hash, group in grouped.items():
        categories = {item["category"] for item in group}
        if len(categories) > 1:
            conflicts.append(
                {
                    "dedup_hash": dedup_hash,
                    "text": group[0]["text"],
                    "categories": sorted(categories),
                    "sources": [item["metadata"] for item in group],
                }
            )
            continue
        first = group[0]
        duplicate_rows_removed += len(group) - 1
        output_rows.append({"text": first["text"], "category": first["category"]})
        provenance_rows.append(
            {
                "row_id": len(output_rows),
                "dedup_hash": dedup_hash,
                "source_count": len(group),
                "sources": json.dumps([item["metadata"] for item in group], ensure_ascii=False),
            }
        )

    counts = Counter(row["category"] for row in output_rows)
    category_counts = {category: counts.get(category, 0) for category in THREAT_CATEGORIES}
    missing_categories = [category for category, count in category_counts.items() if count == 0]
    ready_for_training = bool(output_rows) and not missing_categories and not conflicts

    output_path = Path(output_dir).resolve()
    output_path.mkdir(parents=True, exist_ok=True)
    dataset_path = output_path / "threat_text_dataset.csv"
    provenance_path = output_path / "threat_text_dataset.provenance.csv"
    conflicts_path = output_path / "threat_text_dataset.conflicts.json"
    report_path = output_path / "threat_text_dataset.report.json"

    with dataset_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["text", "category"])
        writer.writeheader()
        writer.writerows(output_rows)
    with provenance_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["row_id", "dedup_hash", "source_count", "sources"])
        writer.writeheader()
        writer.writerows(provenance_rows)
    conflicts_path.write_text(json.dumps(conflicts, indent=2, ensure_ascii=False), encoding="utf-8")
    report = {
        "manifest": str(manifest_file),
        "dataset_path": str(dataset_path),
        "provenance_path": str(provenance_path),
        "category_counts": category_counts,
        "missing_categories": missing_categories,
        "valid_records": len(output_rows),
        "candidate_records": len(candidates),
        "duplicate_rows_removed": duplicate_rows_removed,
        "conflicting_duplicate_groups": len(conflicts),
        "incompatible_sources": incompatible_sources,
        "sources": source_reports,
        "ready_for_training": ready_for_training,
        "training_started": False,
    }
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(
        description="Validate and combine explicitly labelled cybersecurity text datasets. This command never trains a model."
    )
    parser.add_argument("manifest", type=Path, help="JSON manifest describing downloaded source files and explicit label mappings.")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=BACKEND_ROOT / "data" / "prepared",
        help="Directory for the combined CSV and provenance reports.",
    )
    args = parser.parse_args()
    try:
        report = prepare_dataset(args.manifest, args.output_dir)
    except (FileNotFoundError, ManifestValidationError, json.JSONDecodeError) as error:
        print(f"Dataset preparation could not start: {error}", file=sys.stderr)
        return 2

    print(f"Prepared dataset: {report['dataset_path']}")
    print(f"Provenance report: {report['provenance_path']}")
    print("Records by category:")
    for category, count in report["category_counts"].items():
        print(f"  {category}: {count}")
    print(f"Duplicate rows removed: {report['duplicate_rows_removed']}")
    print(f"Conflicting duplicate groups excluded: {report['conflicting_duplicate_groups']}")
    if report["missing_categories"]:
        print("Missing categories: " + ", ".join(report["missing_categories"]))
    if report["incompatible_sources"]:
        print("Incompatible sources:")
        for source in report["incompatible_sources"]:
            print(f"  {source['source_id']}: {source.get('reason', 'incompatible')}")
    print(f"Ready for six-category training: {report['ready_for_training']}")
    print("Training started: False")
    return 0 if report["ready_for_training"] else 3


if __name__ == "__main__":
    raise SystemExit(main())

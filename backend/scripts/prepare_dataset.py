"""Prepare explicitly labelled, provenance-preserving threat text data.

This script only prepares data. It never downloads sources, infers labels from
keywords, creates records, or trains a model.
"""

import argparse
import csv
import hashlib
import json
import mailbox
import re
import sys
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path

import pandas as pd

BACKEND_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_ROOT))
from app.classification.labels import THREAT_CATEGORIES, canonicalize_category

SUPPORTED_FORMATS = {"csv", "tsv", "json", "jsonl", "mbox", "mbox_directory", "pdf"}
OUTPUT_COLUMNS = ["record_id", "text", "category", "source", "source_record_id", "source_name", "aliases", "source_references", "source_native_type", "source_url", "source_version", "publication_date", "licence", "label_basis", "group_id", "content_hash", "review_status", "exclusion_reason"]
EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d[\d ()-]{7,}\d)(?!\w)")
EMPTY_LICENSE_VALUES = {"", "unknown", "unspecified", "not specified", "n/a"}


class ManifestValidationError(ValueError):
    pass


def _clean_text(value):
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return ""
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True)
    return " ".join(unicodedata.normalize("NFKC", str(value)).split()).strip()


def _hash(text):
    return hashlib.sha256(text.casefold().encode("utf-8")).hexdigest()


def _safe_email_text(message):
    subject = _clean_text(message.get("subject", ""))
    chunks = []
    parts = list(message.walk()) if message.is_multipart() else [message]
    for part in parts:
        if part.get_content_type() != "text/plain":
            continue
        payload = part.get_payload(decode=True)
        if isinstance(payload, bytes):
            charset = part.get_content_charset() or "utf-8"
            try:
                chunks.append(payload.decode(charset, "replace"))
            except LookupError:
                chunks.append(payload.decode("utf-8", "replace"))
        else:
            chunks.append(str(payload or ""))
    body = "\n".join(chunks)
    body = EMAIL_RE.sub("[REDACTED_EMAIL]", body)
    body = PHONE_RE.sub("[REDACTED_PHONE]", body)
    return _clean_text(f"Subject: {subject} {body}")


def _read_source(source, path):
    fmt = str(source.get("format") or path.suffix.lstrip(".")).lower()
    if fmt not in SUPPORTED_FORMATS:
        raise ManifestValidationError(f"Unsupported format: {fmt}")
    if fmt == "mbox":
        return [(str(index), _safe_email_text(message)) for index, message in enumerate(mailbox.mbox(path), 1)]
    if fmt == "pdf":
        from pypdf import PdfReader
        text = "\n".join(page.extract_text() or "" for page in PdfReader(str(path)).pages)
        return [(source.get("document_id", path.stem), text)]
    if fmt == "mbox_directory":
        allowed = set(source.get("allowed_files", []))
        if not path.is_dir():
            raise FileNotFoundError(path)
        records = []
        for child in sorted(path.iterdir()):
            if child.name not in allowed:
                continue
            try:
                box = mailbox.mbox(child)
                records.extend((f"{child.name}:{index}", _safe_email_text(message)) for index, message in enumerate(box, 1))
            except (OSError, ValueError) as error:
                # Keep unsafe or malformed files out of processing and expose the reason in the report.
                records.append((f"{child.name}:UNPROCESSED", ""))
        return records
    if fmt in {"csv", "tsv"}:
        header = 0 if source.get("header", "infer") != "none" else None
        names = source.get("column_names") if header is None else None
        if header is None and not isinstance(names, list):
            raise ManifestValidationError("Headerless CSV/TSV sources require column_names.")
        return pd.read_csv(path, sep="\t" if fmt == "tsv" else ",", header=header, names=names, dtype=object, keep_default_na=False, encoding=source.get("encoding", "utf-8"), encoding_errors="replace").to_dict("records")
    with path.open("r", encoding=source.get("encoding", "utf-8"), errors="replace") as handle:
        records = [json.loads(line) for line in handle if line.strip()] if fmt == "jsonl" else json.load(handle)
    if isinstance(records, dict):
        records = records.get("records", records.get("data", records.get("objects", [])))
    if not isinstance(records, list):
        raise ManifestValidationError("JSON/JSONL sources must contain a list of records.")
    return records


def _validate_source(source):
    for key in ("source_id", "path", "source_url", "license", "citation"):
        if not source.get(key):
            raise ManifestValidationError(f"Source is missing required field: {key}")
    if _clean_text(source["license"]).casefold() in EMPTY_LICENSE_VALUES:
        raise ManifestValidationError("Source licence is not declared.")
    if not source.get("fixed_category") and not source.get("category_column") and not source.get("unresolved"):
        raise ManifestValidationError("Source needs fixed_category, category_column, or unresolved=true.")
    if source.get("fixed_category") and not canonicalize_category(source["fixed_category"]):
        raise ManifestValidationError(f"Unsupported category: {source['fixed_category']}")


def _label(source, record):
    if source.get("unresolved"):
        return None, "unresolved_source_label"
    exclusion = source.get("exclude_if", {})
    for column, values in exclusion.items():
        if _clean_text(record.get(column, "")).casefold() in {str(value).casefold() for value in values}:
            return None, "explicitly_excluded_source_type"
    if source.get("fixed_category"):
        return canonicalize_category(source["fixed_category"]), source.get("label_basis", "source_native_fixed_category")
    raw = _clean_text(record.get(source["category_column"], ""))
    label_map = {str(key).casefold(): value for key, value in source.get("label_map", {}).items()}
    if raw.casefold() not in label_map:
        return None, "unmapped_label"
    mapped = label_map[raw.casefold()]
    if mapped is None or _clean_text(mapped).casefold() in {"exclude", "drop", "ignore"}:
        return None, "explicitly_excluded_label"
    return canonicalize_category(mapped), "explicit_label_map"


def _record_text(source, record):
    if isinstance(record, tuple):
        return record[1], record[0]
    columns = source.get("text_columns", [])
    if not columns:
        raise ManifestValidationError("A labelled source needs text_columns.")
    return _clean_text(" ".join(_clean_text(record.get(column, "")) for column in columns)), ""


def _record_metadata(source, record):
    if not isinstance(record, dict):
        return "", "", "", ""
    record_id = _clean_text(record.get(source.get("record_id_column", ""), ""))
    aliases = record.get(source.get("aliases_column", ""), "")
    references = record.get(source.get("references_column", ""), "")
    native_type = record.get(source.get("native_type_column", ""), "")
    return record_id, _clean_text(aliases), _clean_text(references), _clean_text(native_type)


def _near_duplicate_pairs(rows):
    if len(rows) > 5000:
        return []
    pairs = []
    buckets = defaultdict(list)
    for index, row in enumerate(rows):
        text = row["text"].casefold()
        buckets[(row["category"], len(text) // 200, text[:80])].append(index)
    for bucket in buckets.values():
        for offset, left in enumerate(bucket):
            for right in bucket[offset + 1:]:
                a, b = rows[left]["text"], rows[right]["text"]
                if min(len(a), len(b)) < 80 or max(len(a), len(b)) > 10000:
                    continue
                left_words = set(a.casefold().split())
                right_words = set(b.casefold().split())
                if left_words and right_words and len(left_words | right_words) and len(left_words & right_words) / len(left_words | right_words) >= 0.98:
                    pairs.append((rows[left]["record_id"], rows[right]["record_id"]))
    return pairs


def prepare_dataset(manifest_path, output_dir):
    manifest_file = Path(manifest_path).resolve()
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    sources = manifest.get("sources")
    if not isinstance(sources, list) or not sources:
        raise ManifestValidationError("Manifest must contain sources.")
    rows, research_rows, exclusions, source_reports = [], [], [], []
    for source in sources:
        report = {"source_id": source.get("source_id", "<invalid>"), "enabled": source.get("enabled", True), "status": "skipped", "records_read": 0, "accepted_records": 0, "research_records": 0, "excluded_records": 0}
        try:
            _validate_source(source)
            if not source.get("enabled", True):
                report["reason"] = source.get("disabled_reason", "source disabled by manifest")
                source_reports.append(report)
                continue
            path = Path(source["path"])
            if not path.is_absolute():
                path = (manifest_file.parent / path).resolve()
            if source.get("format") == "mbox_directory":
                path_exists = path.is_dir()
            else:
                path_exists = path.is_file()
            if not path_exists:
                raise FileNotFoundError(path)
            records = _read_source(source, path)
            report["records_available"] = len(records)
            if source.get("stix_type"):
                records = [record for record in records if record.get("type") == source["stix_type"]]
                if source.get("active_only"):
                    records = [record for record in records if not record.get("revoked") and not record.get("x_mitre_deprecated")]
            report["records_read"] = len(records)
            if source.get("format") == "mbox_directory":
                available = {child.name for child in path.iterdir()}
                report["excluded_files"] = sorted(set(source.get("excluded_files", [])) | (available - set(source.get("allowed_files", []))))
            for source_index, record in enumerate(records, 1):
                text, mailbox_id = _record_text(source, record)
                source_record_id, aliases, references, native_type = _record_metadata(source, record)
                source_record_id = mailbox_id or source_record_id or str(source_index)
                category, basis = _label(source, record)
                row = {"record_id": f"{source['source_id']}:{source_record_id}", "text": text, "category": category or "", "source": source["source_id"], "source_record_id": source_record_id, "source_name": _clean_text(record.get(source.get("name_column", ""), "")) if isinstance(record, dict) else source.get("document_id", ""), "aliases": aliases, "source_references": references or source.get("source_url", ""), "source_native_type": native_type or source.get("source_native_type", ""), "source_url": source["source_url"], "source_version": source.get("source_version", ""), "publication_date": source.get("publication_date", ""), "licence": source["license"], "label_basis": basis, "group_id": _clean_text(record.get(source.get("group_id_column", ""), "")) if isinstance(record, dict) else source.get("document_id", ""), "content_hash": _hash(text) if text else "", "review_status": "excluded", "exclusion_reason": ""}
                reason = None
                if source_record_id.endswith(":UNPROCESSED"):
                    reason = "unsafe_or_malformed_source_file"
                elif not text:
                    reason = "empty_text"
                elif category is None:
                    reason = basis
                elif source.get("privacy_review_required"):
                    reason = "privacy_review_required"
                elif not source.get("approved_for_training", True):
                    reason = source.get("disabled_reason", "source_not_approved_for_training")
                if reason:
                    row["exclusion_reason"] = reason
                    if source.get("research_only") and category is not None:
                        row["review_status"] = "research_only"
                        research_rows.append(row)
                        report["research_records"] += 1
                    else:
                        exclusions.append(row)
                        report["excluded_records"] += 1
                else:
                    row["review_status"] = "approved"
                    rows.append(row)
                    report["accepted_records"] += 1
            report["status"] = "processed"
        except (FileNotFoundError, ManifestValidationError, pd.errors.ParserError, OSError) as error:
            report.update({"status": "incompatible", "reason": str(error)})
        source_reports.append(report)

    by_hash = defaultdict(list)
    for row in rows:
        by_hash[row["content_hash"]].append(row)
    deduped, duplicate_count, conflicts = [], 0, []
    for content_hash, group in by_hash.items():
        categories = {row["category"] for row in group}
        if len(categories) > 1:
            conflicts.append({"content_hash": content_hash, "records": [row["record_id"] for row in group], "categories": sorted(categories)})
            for row in group:
                row["review_status"], row["exclusion_reason"] = "excluded", "conflicting_duplicate_labels"
                exclusions.append(row)
            continue
        deduped.append(group[0])
        duplicate_count += len(group) - 1
    near_duplicates = _near_duplicate_pairs(deduped)
    # Near duplicates remain in the master set with their original provenance;
    # they are reported for group-aware splitting rather than silently deleted.

    output = Path(output_dir).resolve()
    output.mkdir(parents=True, exist_ok=True)
    paths = {"master_dataset": output / "threat_text_master.csv", "model_ready_dataset": output / "threat_text_model_ready.csv", "excluded_records": output / "threat_text_excluded.csv"}
    for path, data in ((paths["master_dataset"], deduped), (paths["model_ready_dataset"], deduped), (paths["excluded_records"], exclusions)):
        with path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=OUTPUT_COLUMNS)
            writer.writeheader()
            writer.writerows({key: row.get(key, "") for key in OUTPUT_COLUMNS} for row in data)
    manifest_out = output / "source_manifest.json"
    privacy_items = [row for row in exclusions if row.get("exclusion_reason") in {"privacy_review_required", "unsafe_or_malformed_source_file"}]
    privacy_report = {
        "policy": "Only author-documented anonymized public mailboxes are eligible. Email addresses and phone numbers are redacted; names and other identifiers are not guessed and unresolved records are excluded.",
        "private_files_processed": [],
        "privacy_review_records": len(privacy_items),
        "records": privacy_items,
        "source_notes": [source for source in source_reports if source.get("source_id") == "nazario-phishing-corpus"],
    }
    manifest_out.write_text(json.dumps({"manifest": manifest, "source_reports": source_reports}, indent=2, ensure_ascii=False), encoding="utf-8")
    (output / "privacy_review_report.json").write_text(json.dumps(privacy_report, indent=2, ensure_ascii=False), encoding="utf-8")
    phishing_path = output / "phishing_dataset.csv"
    with phishing_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=OUTPUT_COLUMNS)
        writer.writeheader()
        writer.writerows({key: row.get(key, "") for key in OUTPUT_COLUMNS} for row in deduped if row.get("category") == "Phishing")
    malware_path = output / "malware_dataset.csv"
    with malware_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=OUTPUT_COLUMNS)
        writer.writeheader()
        writer.writerows({key: row.get(key, "") for key in OUTPUT_COLUMNS} for row in deduped if row.get("category") == "Malware")
    research_by_hash = {}
    research_duplicate_count = 0
    for row in research_rows:
        if row["content_hash"] in research_by_hash:
            research_duplicate_count += 1
            continue
        research_by_hash[row["content_hash"]] = row
    research_rows = list(research_by_hash.values())
    ransomware_path = output / "ransomware_dataset.csv"
    supplement_path = output / "ransomware_research_supplement.csv"
    for path, data in ((ransomware_path, [row for row in deduped if row.get("category") == "Ransomware"]), (supplement_path, research_rows)):
        with path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=OUTPUT_COLUMNS)
            writer.writeheader()
            writer.writerows({key: row.get(key, "") for key in OUTPUT_COLUMNS} for row in data)
    counts = Counter(row["category"] for row in deduped)
    report = {**{key: str(value) for key, value in paths.items()}, "phishing_dataset": str(phishing_path), "malware_dataset": str(malware_path), "ransomware_dataset": str(ransomware_path), "ransomware_research_supplement": str(supplement_path), "privacy_review_report": str(output / "privacy_review_report.json"), "source_manifest": str(manifest_out), "category_counts": {category: counts.get(category, 0) for category in THREAT_CATEGORIES}, "approved_records": len(deduped), "research_only_records": len(research_rows), "excluded_records_count": len(exclusions), "duplicate_rows_removed": duplicate_count, "conflicting_duplicate_groups": len(conflicts), "near_duplicate_pairs": len(near_duplicates), "conflicts": conflicts, "sources": source_reports, "training_started": False, "ready_for_training": all(counts.get(category, 0) > 0 for category in THREAT_CATEGORIES) and not conflicts}
    (output / "dataset_quality_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    malware_sources = {"mitre-attack-enterprise-20.1", "brandefense-malware-families", "cisa-malware-analysis-reports", "cisa-mar-10435108", "cisa-mar-10445155"}
    alias_index = defaultdict(list)
    for row in deduped:
        if row.get("category") != "Malware":
            continue
        names = [row.get("source_name", "")] + re.split(r"[;,|]", row.get("aliases", ""))
        for name in names:
            normalized = _clean_text(name).casefold()
            if normalized and normalized not in {"nan", "none"}:
                if row["record_id"] not in alias_index[normalized]:
                    alias_index[normalized].append(row["record_id"])
    alias_groups = [{"alias": alias, "records": records} for alias, records in alias_index.items() if len(records) > 1]
    brandefense_rows = [row for row in deduped if row.get("source") == "brandefense-malware-families"]
    mitre_referenced = sum("attack.mitre.org" in row.get("source_references", "") for row in brandefense_rows)
    cisa_referenced = sum("cisa.gov" in row.get("source_references", "") for row in brandefense_rows)
    malware_report = {"approved_malware_records": counts.get("Malware", 0), "sources": [source for source in source_reports if source.get("source_id") in malware_sources], "duplicate_rows_removed_total": duplicate_count, "near_duplicate_pairs_total": len(near_duplicates), "conflicting_duplicate_groups": len(conflicts), "family_alias_duplicate_groups": alias_groups, "brandefense_profiles_citing_mitre": mitre_referenced, "brandefense_profiles_citing_cisa": cisa_referenced, "excluded_records": sum(1 for row in exclusions if row.get("source") in malware_sources), "training_started": False}
    (output / "malware_quality_report.json").write_text(json.dumps(malware_report, indent=2, ensure_ascii=False), encoding="utf-8")
    ransomware_sources = {"brandefense-ransomware-groups", "cisa-ransomware-fivehands", "cisa-ransomware-akira"}
    ransomware_alias_index = defaultdict(list)
    for row in research_rows:
        for name in [row.get("source_name", "")] + re.split(r"[;,|]", row.get("aliases", "")):
            normalized = _clean_text(name).casefold()
            if normalized and normalized not in {"nan", "none"} and row["record_id"] not in ransomware_alias_index[normalized]:
                ransomware_alias_index[normalized].append(row["record_id"])
    ransomware_alias_groups = [{"alias": alias, "records": records} for alias, records in ransomware_alias_index.items() if len(records) > 1]
    malware_names = set()
    for row in deduped:
        if row.get("category") == "Malware":
            malware_names.update(_clean_text(name).casefold() for name in [row.get("source_name", "")] + re.split(r"[;,|]", row.get("aliases", "")) if _clean_text(name))
    ransomware_malware_overlap = [row["record_id"] for row in research_rows if _clean_text(row.get("source_name", "")).casefold() in malware_names]
    ransomware_report = {"records_found": len(research_rows), "approved_for_training": sum(1 for row in deduped if row.get("category") == "Ransomware"), "research_only_records": len(research_rows), "unique_research_group_ids": len({row.get("group_id") for row in research_rows if row.get("group_id")}), "research_duplicates_removed": research_duplicate_count, "group_alias_duplicate_groups": ransomware_alias_groups, "overlap_with_approved_malware_records": ransomware_malware_overlap, "sources": [source for source in source_reports if source.get("source_id") in ransomware_sources], "excluded_records": sum(1 for row in exclusions if row.get("source") in ransomware_sources), "licensing_note": "Brandefense is CC BY 4.0. CISA TLP:CLEAR/WHITE records remain research-only because TLP markings do not replace standard copyright review.", "training_started": False}
    (output / "ransomware_quality_report.json").write_text(json.dumps(ransomware_report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description="Prepare explicitly labelled CyberGuard text data; never downloads or trains.")
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--output-dir", type=Path, default=BACKEND_ROOT / "data" / "prepared")
    args = parser.parse_args()
    try:
        report = prepare_dataset(args.manifest, args.output_dir)
    except (FileNotFoundError, ManifestValidationError, json.JSONDecodeError) as error:
        print(f"Dataset preparation could not start: {error}", file=sys.stderr)
        return 2
    print(json.dumps({"category_counts": report["category_counts"], "approved_records": report["approved_records"], "excluded_records": report["excluded_records_count"], "ready_for_training": report["ready_for_training"], "training_started": False}, indent=2))
    return 0 if report["ready_for_training"] else 3


if __name__ == "__main__":
    raise SystemExit(main())

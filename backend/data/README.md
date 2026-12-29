# CyberGuard dataset preparation

`backend/scripts/prepare_dataset.py` prepares explicitly labelled text for the four planned categories: `Phishing`, `Malware`, `Ransomware`, and `Spam`. It does not download data, infer labels from keywords, create records, or train a model.

The active manifest is `backend/data/dataset_manifest.json`. Sources are opt-in. A source with `enabled: false` is recorded as unavailable or unresolved and is not processed. This is intentional for private Nazario mailboxes, MITRE records without a source-native Malware/Ransomware distinction, unreviewed CISA reports, and the currently unapproved ransomware sources.

The approved local sources are the existing UCI SMS Spam Collection and the four earlier public Nazario mailboxes documented by the author as anonymized. UCI contributes 642 Spam records after exact deduplication. Nazario contributes only after email/phone redaction and exact/near-duplicate checks; later non-anonymized files and `private-phishing4.mbox` are not retained or processed.

## Run

From the repository root:

```powershell
python backend\scripts\prepare_dataset.py backend\data\dataset_manifest.json
```

The command returns exit code `3` while any of the four categories is missing. That is an expected safety result until approved Phishing, Malware, and Ransomware sources are supplied. It never invokes the model trainer.

## Outputs

Generated files are written to `backend/data/prepared/`:

- `threat_text_master.csv` — cleaned, deduplicated approved records with the full provenance schema.
- `threat_text_model_ready.csv` — the same approved records, intentionally withheld from training until all categories and review requirements pass.
- `threat_text_excluded.csv` — empty text, unmapped labels, privacy-review items, unresolved labels, unavailable-source records, and duplicate/conflict exclusions.
- `source_manifest.json` — manifest plus per-source processing results.
- `dataset_quality_report.json` — source counts, category counts, duplicates, conflicts, exclusions, and readiness.

Every retained or excluded record has fields for `record_id`, `text`, `category`, `source`, `source_record_id`, `source_url`, `source_version`, `licence`, `label_basis`, `group_id`, `content_hash`, `review_status`, and `exclusion_reason`.

## Source rules

- Do not place or process `private-phishing4.mbox`. The active manifest allows only `20051114.mbox`, `phishing0.mbox`, `phishing1.mbox`, and `phishing2.mbox`; later non-anonymized files are excluded.
- Do not assign MITRE Malware/Ransomware labels from names, descriptions, or keywords. The inspected Enterprise v20.1 bundle had no populated `malware_types` values.
- Brandefense files use publisher-defined profile semantics, but ransomware group profiles are supplementary and are not independent incident records.
- CISA reports require per-report licence and category review.
- The Ransomware Decade and CIRA remain disabled until their legal/access restrictions are resolved.

The pipeline performs exact duplicate detection and bounded near-duplicate detection for small approved inputs. It does not silently delete records: all exclusions are reported with reasons. Group-level splitting by campaign, malware family, ransomware group, incident, or mailbox must be implemented before model training.

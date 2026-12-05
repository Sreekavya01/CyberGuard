# Figshare CSV Inspection Report

Inspection date: 2026-12-05

The seven copied CSV files were inspected read-only. No CSV files, manifest files, frontend files, Firebase files, or model artifacts were modified.

## Interpretation used

- Email text is treated as the combination of `subject` and `body`, matching the existing preparation script's support for multiple `text_columns`.
- “Empty text” means both `subject` and `body` are empty after trimming whitespace.
- “Exact duplicate text records” counts repeated exact `subject + newline + body` values after the first occurrence. This is not a label-based deduplication and does not assign or change labels.
- Label values are reported exactly as stored. No automatic mapping was performed.

## Summary

| File | Rows | Text columns | Label column | Missing/empty text | Missing labels | Exact duplicate text occurrences | Existing-script processing |
|---|---:|---|---|---:|---:|---:|---|
| `TREC-05.csv` | 56,088 | `subject` + `body` | `label` | 674 | 813 | 779 | **No, as-is: pandas buffer-overflow parser error** |
| `TREC-06.csv` | 16,463 | `subject` + `body` | `label` | 47 | 63 | 61 | **No, as-is: pandas buffer-overflow parser error** |
| `TREC-07.csv` | 53,757 | `subject` + `body` | `label` | 0 | 0 | 74 | Yes, schema-compatible; requires an explicit label map |
| `CEAS-08.csv` | 39,154 | `subject` + `body` | `label` | 0 | 0 | 9 | Yes, schema-compatible; requires an explicit label map |
| `Assassin.csv` | 5,809 | `subject` + `body` | `label` | 0 | 0 | 0 | Yes, schema-compatible; requires an explicit label map |
| `Enron.csv` | 29,767 | `subject` + `body` | `label` | 0 | 0 | 22 | Yes, schema-compatible; requires an explicit label map |
| `Ling.csv` | 2,859 | `subject` + `body` | `label` | 0 | 0 | 0 | Yes, schema-compatible; requires an explicit label map |

## Per-file details

### `TREC-05.csv`

Columns: `sender`, `receiver`, `date`, `subject`, `body`, `label`, `urls`

Label counts:

| Original value | Count |
|---|---:|
| `0` | 32,329 |
| `1` | 22,946 |
| missing/empty | 813 |

Text is in `subject` and `body`. There are 674 records where both are empty, 813 missing labels, and 779 repeated combined-text occurrences.

Full-file parsing with the existing script's default pandas parser failed with:

```text
ParserError: Error tokenizing data. C error: Buffer overflow caught - possible malformed input file.
```

### `TREC-06.csv`

Columns: `sender`, `receiver`, `date`, `subject`, `body`, `label`, `urls`

Label counts:

| Original value | Count |
|---|---:|
| `0` | 12,411 |
| `1` | 3,989 |
| missing/empty | 63 |

Text is in `subject` and `body`. There are 47 records where both are empty, 63 missing labels, and 61 repeated combined-text occurrences.

Full-file parsing with the existing script's default pandas parser failed with the same buffer-overflow `ParserError` reported for `TREC-05.csv`.

### `TREC-07.csv`

Columns: `sender`, `receiver`, `date`, `subject`, `body`, `label`, `urls`

Label counts:

| Original value | Count |
|---|---:|
| `0` | 24,358 |
| `1` | 29,399 |

Text is in `subject` and `body`. No combined text records are empty. There are 74 repeated combined-text occurrences.

### `CEAS-08.csv`

Columns: `sender`, `receiver`, `date`, `subject`, `body`, `label`, `urls`

Label counts:

| Original value | Count |
|---|---:|
| `0` | 17,312 |
| `1` | 21,842 |

Text is in `subject` and `body`. No combined text records are empty. There are 9 repeated combined-text occurrences.

### `Assassin.csv`

Columns: `sender`, `receiver`, `date`, `subject`, `body`, `label`, `urls`

Label counts:

| Original value | Count |
|---|---:|
| `0` | 4,091 |
| `1` | 1,718 |

Text is in `subject` and `body`. No combined text records are empty, and no repeated combined-text occurrences were found.

### `Enron.csv`

Columns: `subject`, `body`, `label`

Label counts:

| Original value | Count |
|---|---:|
| `0` | 15,791 |
| `1` | 13,976 |

Text is in `subject` and `body`. No combined text records are empty. There are 22 repeated combined-text occurrences.

### `Ling.csv`

Columns: `subject`, `body`, `label`

Label counts:

| Original value | Count |
|---|---:|
| `0` | 2,401 |
| `1` | 458 |

Text is in `subject` and `body`. No combined text records are empty, and no repeated combined-text occurrences were found.

## Processing conclusion

All seven files have a recognizable email-text schema and an explicit `label` column. The existing preparation script can represent the usable schema with `text_columns: ["subject", "body"]` and `category_column: "label"`, but it requires an explicit label map; it does not infer labels automatically.

`TREC-05.csv` and `TREC-06.csv` are not safely processable by the existing script without addressing the full-file pandas parser error. The other five files are structurally compatible, subject to an explicit future decision about the meaning of labels and handling of duplicate or empty records.

No label was mapped to `Phishing`, and no model training was performed.

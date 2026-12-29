# CyberGuard machine-learning development report

Date: 2026-12-08

## Scope and safety status

The existing experimental Phishing-Spam model was preserved. No four-category production model was trained or installed because the approved Ransomware count is zero and the approved Malware class contains only one category with 53 records. The live `/api/classify` route and its four-label registry remain gated on a validated four-category artifact.

## Dataset audit

| Category | Approved records | Research-only records | Treatment |
|---|---:|---:|---|
| Phishing | 1,279 | 0 | Existing experimental binary model preserved |
| Spam | 642 | 0 | Existing experimental binary model preserved |
| Malware | 53 | 0 | Experimental binary detector trained |
| Ransomware | 0 | 30 | Not trained |

The approved Malware records contain 51 Brandefense family profiles and two individually reviewed CISA Malware Analysis Reports. The preparation output reports no conflicting duplicate groups and the Malware experiment removed no empty or exact-duplicate rows. The research-only Ransomware material consists of 28 Brandefense group profiles and two CISA advisories; these are not independent incident records and remain outside training pending licensing and legal review.

## Models and evaluation

### Existing Phishing-Spam experiment

The existing isolated TF-IDF plus LinearSVC Phishing-Spam artifact and evaluation reports were not overwritten. Its documented limitations remain: random in-distribution splitting and source/channel correlation between Nazario Phishing and UCI Spam.

### Malware experiment

`experimental_malware_detector.joblib` was trained with 53 approved Malware records and a deterministic 53-record approved Phishing/Spam background sample. Evaluation used five-fold `StratifiedGroupKFold`, keeping each source group in one fold.

Reported metrics: accuracy 1.0000, macro precision 1.0000, macro recall 1.0000, and macro F1 1.0000 (106 validation predictions). These numbers are not a general Malware accuracy claim: the negative set is a proxy background sample, the classes have strong source/style differences, and the Malware records are family profiles rather than independent incidents. The detector is therefore experimental only. Non-Malware outputs are exposed as `Unknown/Abstain`, not as a benign verdict, and no confidence probability is displayed.

### Ransomware and unified model

No Ransomware classifier was trained. No unified four-category model was trained or integrated. Training one would require fabricating or relabelling data, or using the 30 research-only records despite their legal/independence limitations.

## Integration

The Intelligence page now offers two explicitly experimental modes: the preserved Phishing/Spam analyzer and the isolated Malware detector. Ransomware remains visibly marked as not trained. Firebase authentication, URLhaus ingestion, Firestore persistence, dashboard pages, and the production classification route were preserved. Experimental results are not written to Firestore by these endpoints.

## Files changed

- `backend/scripts/train_experimental_malware_detector.py`
- `backend/app/experimental_malware.py`
- `backend/app/routes/experimental_classification.py`
- `backend/app/config.py`
- `backend/tests/test_urlhaus.py`
- `frontend/src/services/classificationService.js`
- `frontend/src/App.jsx`
- `.gitignore`
- `docs/ML_DEVELOPMENT_FINAL_REPORT.md`
- Generated: `backend/data/experimental_malware_detector_evaluation.json` and `.md`; local artifact `backend/artifacts/experimental_malware_detector.joblib`

## Tests and checks

- Dataset preparation outputs and provenance reports inspected.
- Malware experiment completed from the backend virtual environment.
- New detector unit and endpoint safety tests added, including empty input, authentication, unsupported labels, and abstention.
- Backend Python compilation and test suite should be run with `backend\\.venv\\Scripts\\python.exe`.
- Frontend lint and production build should be run with `npm.cmd run lint --prefix frontend` and `npm.cmd run build --prefix frontend`.

## Remaining limitations

The project still needs a legally cleared, source-native, independently labelled Ransomware text corpus and a stronger Malware corpus with representative non-Malware controls. Future unified evaluation should use group-aware source/campaign/family splits and an independently held-out test set. Until then, the four-category production classifier must remain unavailable.

# CyberGuard Final Test Report

Date: 2026-12-05

## Final status

**NOT READY FOR DEMO** as a fully verified end-to-end IEEE demonstration.

The application builds, the Flask API starts, validation is handled, and the UI has an honest model-unavailable state. The remaining blockers are end-to-end Firebase authentication/Firestore verification in this environment and the absence of a valid trained model artifact. The dashboard can still be shown in its clearly labelled demonstration states.

## Architecture checked

- React/Vite frontend in `frontend/` with React Router and the existing dark CyberGuard dashboard.
- Flask backend in `backend/` with `/api/health` and authenticated `/api/classify` routes.
- Firebase Web SDK in the frontend for authentication and Firestore listeners.
- Firebase Admin SDK in the backend for private token verification and Firestore writes.
- Dataset preparation scripts and manifests in `backend/data/`.
- No frontend access to the Firebase service-account credential.

## Frontend results

| Check | Result |
|---|---|
| `npm.cmd run build --prefix frontend` | PASS; 2,839 modules transformed and production bundle created |
| `npm.cmd run lint --prefix frontend` | PASS exit code; three non-blocking unused legacy declaration warnings remain |
| SPA route smoke check | PASS; `/`, `/monitoring`, `/classification`, `/emerging`, `/alerts`, `/sources`, `/reports`, and `/settings` served successfully by the local Vite server |
| Login screen visual check | PASS; dark theme and responsive layout rendered correctly |
| Empty login validation | PASS; browser required-field validation appeared when submitting blank credentials |
| Authenticated page visual check | NOT COMPLETED; no test Firebase account or ID token was available for safe automation |

The existing navigation, dark theme, loading/empty/error messaging, Firestore-backed views, and demonstration fallbacks were preserved. Alerts filters, local settings controls, report downloads/print, and source-detail demonstration actions are functional. The large production JavaScript chunk produces a Vite size warning, not a build failure.

## Backend results

| Check | Result |
|---|---|
| Python compilation | PASS: `python -m compileall -q backend/app backend/scripts` |
| Flask `/api/health` | PASS: HTTP 200 |
| Empty JSON classification payload | PASS: HTTP 400 |
| Blank text classification payload | PASS: HTTP 400 |
| Overlong text payload | PASS: HTTP 400 |
| Missing Firebase authorization | PASS: HTTP 401 |
| Authenticated request with no model artifact | PASS: HTTP 503 in the token-stubbed validation test |
| Firebase Admin configuration | PASS: configured project `cyberguard-5d546` is detected |

The health response reports `status: ok`, `firebase_admin.status: ready`, and `ml_model.status: not_trained`. No model prediction or accuracy claim is made.

## Firebase findings

Frontend listeners are implemented through `onSnapshot` in `frontend/src/services/firestoreService.js`, and permission/network errors are surfaced to the UI. Backend requests require a Firebase bearer token before classification or persistence.

The private Admin SDK configuration initializes correctly. A live Firestore read did not complete within the test timeout, so successful cloud reads or writes are **not claimed**. No Firestore rules file is checked into this repository, so deployed security rules could not be verified here. Credentials remain outside frontend code and are not included in this report.

## Machine-learning and dataset status

No training was performed during this final pass and no model artifact exists in `backend/artifacts/`.

- UCI SMS Spam Collection is source-labelled and valid for the Spam category: 747 source `spam` rows, 642 prepared deduplicated Spam rows after the configured preparation workflow.
- The seven Figshare email files contain mixed binary labels and legitimate mail; their source metadata does not establish that every label-1 record is phishing. They are not mapped to Phishing.
- TREC-05 and TREC-06 also have parser/format issues under the current inspection workflow.
- `Cybersecurity_Dataset.csv` has sparse text, inconsistent predicted/category fields, and synthetic/example-like content; it is not used as authoritative training data.
- There is therefore no defensible six-category training set and no honest accuracy number to report.

Original raw files were not modified.

## Remaining blockers

1. Provide a controlled test Firebase account or run the application with a user who can authenticate, then verify Firestore reads and writes against deployed security rules.
2. Add or approve a genuinely labelled, provenance-supported dataset for the missing categories before training.
3. Optionally split the large frontend bundle to remove the Vite size warning.
4. Remove the unused legacy component declarations if a clean-warning lint result is required.


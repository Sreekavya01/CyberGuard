# CyberGuard IEEE Project Demo Guide

## Project overview

CyberGuard is a React and Flask prototype for real-time cyber-threat classification, analyst review, trend visualization, and emerging-threat demonstration. It preserves the intended six-category taxonomy in the interface, while exposing only capabilities supported by verified data and services.

## Technologies and architecture

- Frontend: React, Vite, React Router, Lucide icons, Recharts, Firebase Web SDK.
- Backend: Python, Flask, Flask-CORS, Firebase Admin SDK, joblib/scikit-learn pipeline support.
- Storage: Firebase Authentication and Firestore for authenticated threat records; local prepared CSV files for dataset workflows.
- Security boundary: the browser uses public Firebase web configuration; the Flask server keeps the service-account credential private and verifies Firebase ID tokens.

The normal flow is: user signs in with Firebase -> frontend sends an ID token and text to Flask -> Flask validates the request and model availability -> a valid result is persisted through the private Admin SDK -> Firestore listeners update dashboard pages.

## Start the project

From the project root:

```powershell
# Backend
backend\.venv\Scripts\python.exe backend\run.py

# Frontend, in a second terminal
npm.cmd run dev --prefix frontend
```

If the backend entry point is configured differently in a local checkout, use the command documented in `backend/README.md`. The frontend normally opens at `http://localhost:5173` and the backend at `http://127.0.0.1:5000`.

## Demonstration sequence

1. Open the frontend and show the dark CyberGuard login screen.
2. Sign in with a permitted Firebase account. Do not display credentials or service-account files.
3. Show Dashboard and Live Threat Monitoring. Explain that Firestore-backed records are live only when the authenticated listener connects; otherwise the page identifies its demonstration state.
4. Open Classification. Enter a short report, select a source, and submit. A missing model is intentionally reported as unavailable rather than producing a fabricated category.
5. Open Alerts. Demonstrate filtering and marking local demonstration alerts as read, or show authenticated Firestore alerts when records are available.
6. Open Emerging Threats. Explain that concentration/trend signals are indicators, not confirmed attacks, and that no external real-time intelligence feed is claimed.
7. Open Reports. Demonstrate the clearly labelled sample report when Firestore is empty, or export the authenticated Firestore report when records are available.
8. Open Sources and Settings. Explain which source cards are demonstrations and show the local preference controls plus Firebase provider status.
9. Sign out and verify that protected routes return to the login flow.

## Dataset and ML limitations

The only currently safe prepared category is Spam from the UCI SMS Spam Collection. The source contains 747 native `spam` records; the prepared output contains 642 deduplicated Spam rows. The Figshare email collections are preserved for inspection but are not assigned to Phishing because their mixed labels and dataset semantics do not support that mapping. The Cybersecurity CSV is not treated as authoritative because its text coverage and predicted/category consistency are inadequate.

No model was trained for this final demonstration pass. Do not claim accuracy, six-category coverage, or real-time threat intelligence. The UI intentionally communicates the model-unavailable state.

## Verification commands

```powershell
npm.cmd run build --prefix frontend
npm.cmd run lint --prefix frontend
backend\.venv\Scripts\python.exe -m compileall -q backend\app backend\scripts
backend\.venv\Scripts\python.exe -c "import sys; sys.path.insert(0, 'backend'); from app import create_app; print(create_app().test_client().get('/api/health').get_json())"
```

Observed final-pass results: frontend build passed; lint exited successfully with three unused legacy declaration warnings; Python compilation passed; `/api/health` returned HTTP 200 with Firebase Admin ready and ML model not trained. Authenticated Firestore reads/writes were not claimed because a live read timed out in the available environment.

## Known limitations

- No trained model artifact is present.
- Full authenticated browser testing requires a permitted Firebase test account.
- Deployed Firestore security rules are not represented in this repository and therefore were not independently verified.
- External intelligence connectors are demonstration descriptions only.
- The production JavaScript bundle is larger than Vite's 500 kB advisory threshold.


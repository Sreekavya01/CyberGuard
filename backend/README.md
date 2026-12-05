# CyberGuard Python Backend

This folder contains the CyberGuard Flask backend, machine-learning training pipeline, and protected classification-to-Firestore flow. The pipeline uses a TF-IDF text vectorizer and a linear SVM classifier (`LinearSVC`) for these categories:

## Current MVP status

The backend is a Flask API for the CyberGuard React dashboard. It validates Firebase ID tokens before classification and persists only valid model results to the private Firestore `threats` collection. The `/api/health` endpoint is available without authentication and reports whether Firebase Admin credentials and a model artifact are configured.

The current workspace has **no validated six-category model artifact**, so inference is intentionally unavailable. The available datasets do not justify training one: the UCI corpus contributes Spam only; the Figshare collection is a mixed spam/phishing corpus and two large files currently fail the existing pandas parser; and `Cybersecurity_Dataset.csv` contains repeated synthetic/example descriptions. No accuracy, confidence, or severity result is claimed.

The six-category taxonomy remains part of the project contract:

- DDoS
- Botnets
- Malware
- Phishing
- Spam
- Ransomware

No training data, model artifact, or accuracy result is included in this repository. The backend does not invent classifications. A real CSV dataset and a Firebase Admin service-account configuration are required before authenticated prediction requests can create records.

## Windows PowerShell setup

From the repository root:

```powershell
py -3 -m venv backend\.venv
backend\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r backend\requirements.txt
```

If PowerShell blocks activation, run this once in a PowerShell window where you understand the policy change:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

The backend virtual environment is already ignored by Git. Re-run the `pip install` command whenever dependencies need to be restored.

## Dataset format

Provide a real CSV file with two columns named `text` and `category`:

```csv
text,category
<real cybersecurity text>,DDoS
<real cybersecurity text>,Malware
```

The example rows above are placeholders for the file format only; do not train on them. Text must be non-empty and categories must match one of the six supported labels. Category matching is case-insensitive and surrounding whitespace is removed. Rows with missing text/category or unsupported categories are dropped and reported. All six categories and enough examples per category are required for the project classifier's stratified train/test split; a practical dataset should contain substantially more rows.

## Acquire and prepare real labelled text

See [`backend/data/README.md`](data/README.md) for source links, exact local paths, explicit label mappings, licensing/provenance handling, and compatibility limits. The preparation command creates the required `text,category` CSV and reports missing categories; it never trains a model.

```powershell
python backend\scripts\prepare_dataset.py backend\data\dataset_manifest.json
```

Do not run the trainer until the preparation report says `ready_for_training: true`. The default trainer also blocks incomplete six-category datasets. The `--allow-partial-categories` option is reserved for separate experiments and is not suitable for the CyberGuard six-class model.

## Train and evaluate

With the virtual environment active, run this from the repository root:

```powershell
python backend\scripts\train_classifier.py C:\path\to\your\real-threat-dataset.csv
```

Optional column names, test size, random seed, and artifact path can be supplied:

```powershell
python backend\scripts\train_classifier.py C:\path\to\dataset.csv `
  --text-column description `
  --category-column label `
  --test-size 0.2 `
  --random-state 42 `
  --output backend\artifacts\threat_classifier.joblib
```

On success, the command prints the dataset cleaning report, accuracy, macro precision, macro recall, macro F1-score, per-category report, and the six-by-six confusion matrix. The joblib artifact is written under `backend\artifacts\` and is ignored by Git. If no real dataset is supplied, training stops with an error and no metrics are claimed.

## Run the API

Start the backend from the repository root:

```powershell
python backend\run.py
```

Check health:

```powershell
Invoke-RestMethod http://127.0.0.1:5000/api/health
```

Before training, the health response reports `ml_model.status` as `not_trained`. After a successful training command, it reports `available`; the model is loaded only when a prediction request needs it.

Classify text after a model has been trained:

```powershell
$body = @{ text = 'Describe a real cybersecurity event here' } | ConvertTo-Json
Invoke-RestMethod -Method Post `
  -Uri http://127.0.0.1:5000/api/classify `
  -ContentType 'application/json' `
  -Body $body
```

Without a trained artifact, `/api/classify` returns HTTP 503 with `model_status: not_trained`. Without Firebase Admin credentials, it returns HTTP 503 with `firebase_status: not_configured`. It never returns a made-up category or creates a Firestore record in either case.

## Protected classification API

`POST /api/classify` requires a Firebase Authentication ID token. The backend verifies the token with Firebase Admin SDK before loading the model or writing to Firestore. The service-account private key never reaches the browser.

PowerShell example after signing in through the existing React app and obtaining the current user's ID token:

```powershell
$token = '<Firebase ID token from the authenticated user session>'
$body = @{ text = 'A coordinated UDP packet flood is overwhelming a public service'; source = 'CyberGuard dashboard' } | ConvertTo-Json
Invoke-RestMethod -Method Post `
  -Uri http://127.0.0.1:5000/api/classify `
  -Headers @{ Authorization = "Bearer $token" } `
  -ContentType 'application/json' `
  -Body $body
```

The response contains the predicted category, Firestore document ID, storage status, and status. The current `LinearSVC` artifact does not expose calibrated probabilities, so no confidence or severity value is stored. A `confidence_supported: false` response is intentional. Severity is also omitted because the classifier does not perform a validated severity assessment.

The React app includes `frontend/src/services/classificationService.js`, which obtains the signed-in user's Firebase ID token and calls this endpoint. Set `VITE_CLASSIFICATION_API_URL` in `frontend/.env` if the backend is not running at `http://127.0.0.1:5000`.

Successful writes use the existing `threats` collection fields expected by the dashboard:

- `summary`: normalized text truncated to the configured safe length
- `category` and `predictedCategory`
- `source`
- `detectionDate`, `detectedAt`, `createdAt`, and `updatedAt` using Firestore server timestamps
- `status: New`
- `createdBy` containing the authenticated Firebase UID
- `classifier: tfidf-linear-svm`

The document ID is a deterministic hash of the normalized text, category, and source. Repeating the same classification from the same source returns the existing document ID instead of creating a duplicate. The existing React `onSnapshot` listener then receives the record automatically, and the dashboard switches from sample data to Firestore-backed data when the collection contains records.

## Firebase Admin credentials

The existing Firebase Admin integration remains secure and separate from the React web configuration:

1. Open Firebase Console and select the CyberGuard project.
2. Open Project settings -> Service accounts.
3. Select **Generate new private key**.
4. Save the JSON file at `backend\secrets\firebase-service-account.json`.
5. Copy `backend\.env.example` to `backend\.env`.
6. Set `FIREBASE_PROJECT_ID` and `FIREBASE_CREDENTIALS_PATH` in the local `.env` file.

Never commit the service-account JSON or paste private keys into source code. Firestore security rules and Firebase Authentication are not changed by this ML pipeline.

## Project structure

```text
backend/
|-- app/
|   |-- classification/     # Dataset validation, training, and prediction service
|   |-- firebase/           # Firebase Admin auth and Firestore persistence
|   |-- models/             # Joblib model registry
|   |-- preprocessing/      # Cybersecurity text normalization
|   `-- routes/             # Flask API blueprints
|-- scripts/
|   `-- train_classifier.py # Training and evaluation CLI
|-- requirements.txt
|-- run.py
|-- .env.example
`-- README.md
```

## MVP architecture

```text
React/Vite dashboard
  -> Firebase Authentication (browser SDK)
  -> Flask /api/health and /api/classify
       -> Firebase Admin ID-token verification
       -> validated joblib TF-IDF/LinearSVC artifact, when available
       -> authenticated Firestore write to threats
  -> Firestore onSnapshot listeners for dashboard, monitoring, alerts, reports, and trends
```

The frontend always labels empty Firestore collections as demonstration fallbacks. Emerging-threat views summarize stored workspace records when available; they do not claim external real-time intelligence or confirmed attacks. Reports generated from Firestore are operational summaries, not model-evaluation reports.

## URLhaus ingestion

The backend includes a protected `POST /api/ingest/urlhaus` endpoint. It calls the authenticated URLhaus recent-URLs JSON API, keeps only records whose source-native `threat` is `malware_download`, and stores them as `Malware` documents in the existing `threats` collection through Firebase Admin SDK. Document IDs are deterministic from the URLhaus ID or URL, so repeated imports are reported as duplicates and do not create another document.

Set `ABUSECH_AUTH_KEY` only in `backend/.env`. It is never sent to the frontend or included in responses and logs. URLhaus recommends not fetching the generated feed more often than every five minutes. The endpoint requires a Firebase ID token:

```powershell
$token = "<Firebase ID token>"
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:5000/api/ingest/urlhaus `
  -Headers @{ Authorization = "Bearer $token" }
```

The response reports only `fetched`, `imported`, and `duplicates` counts. After a successful import, the authenticated frontend's Firestore listener will show the records in Live Threat Monitoring.

## Verified local checks

From the repository root:

```powershell
npm.cmd run build --prefix frontend
npm.cmd run lint --prefix frontend
backend\.venv\Scripts\python.exe -m compileall -q backend\app backend\scripts
```

The backend health check is:

```powershell
backend\.venv\Scripts\python.exe -c "from app import create_app; print(create_app().test_client().get('/api/health').get_json())"
```

Firebase Admin initialization is verified locally from the private service-account path. A live Firestore collection read requires network access and may time out; the app reports read failures instead of falling back silently.

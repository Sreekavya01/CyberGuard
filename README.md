# CyberGuard IEEE Project

Real-Time Automated Cyber Threat Classification and Emerging Threat Detection Framework.

## Project overview

CyberGuard is a dark React dashboard backed by Flask, Firebase Authentication, and Firestore. It presents six intended threat categories—DDoS, Botnets, Malware, Phishing, Spam, and Ransomware—and provides an authenticated path for classifying text and saving valid results to Firestore.

## Architecture

```text
React/Vite dashboard
  -> Firebase Authentication + Firestore listeners
  -> Flask API (/api/health, /api/classify)
       -> Firebase Admin token verification
       -> validated TF-IDF/LinearSVC artifact, when available
       -> private Firestore threats write
```

Dashboard pages prefer authenticated Firestore records. Empty collections show clearly marked demonstration fallbacks. Emerging Threats summarizes stored records when available; it does not claim external real-time intelligence or confirmed attacks.

## Technologies

- Frontend: React 19, Vite, React Router, Recharts, Lucide React, Oxlint
- Backend: Flask, Flask-CORS, pandas, scikit-learn, joblib, Firebase Admin SDK
- Persistence/authentication: Firebase Authentication and Cloud Firestore

## Installation and run

### Backend

```powershell
py -3 -m venv backend\.venv
backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
backend\.venv\Scripts\python.exe backend\run.py
```

The backend uses `backend/.env` for local settings and Firebase Admin credentials. Never commit `backend/secrets/firebase-service-account.json` or any private key.

### Frontend

```powershell
npm.cmd install --prefix frontend
npm.cmd run dev --prefix frontend
```

Copy Firebase web-app values into the local `frontend/.env`. Set `VITE_CLASSIFICATION_API_URL` if the backend is not at `http://127.0.0.1:5000`.

### Health check

```powershell
Invoke-RestMethod http://127.0.0.1:5000/api/health
```

## Dataset sources and limitations

- UCI SMS Spam Collection: genuine source-labelled SMS data, but it contributes Spam only; ham rows are excluded.
- Figshare Seven Phishing Email Datasets: historical email corpora with native binary labels, but label `1` is a mixed spam/phishing class and requires explicit policy before use as strict Phishing. TREC-05 and TREC-06 also need parser handling in the current preparation script.
- `Cybersecurity_Dataset.csv`: inspected as synthetic/example-like because it has only five repeated descriptions, inconsistent predicted labels, and placeholder-looking IOCs. It is not used for training.

No original raw dataset is modified. The manifest is not expanded with unverified label mappings.

## ML status and evaluation

No validated six-category model artifact is currently available. Therefore no model accuracy, confidence, or severity result is claimed. The API intentionally returns `503 model_status: not_trained` instead of producing a fallback or keyword-based prediction. Train only after a genuine, provenance-preserving, six-category dataset passes validation.

## Completed MVP features

- Existing dark dashboard and React navigation preserved.
- Firebase Authentication flow and provider settings preserved.
- Firestore-backed dashboard, monitoring, alerts, reports, and trend summary with loading, empty, error, and demo states.
- Authenticated classification form connected to Flask and model-readiness reporting.
- Backend ID-token verification and deduplicated Firestore persistence path.
- Responsive layout and existing frontend build/lint pipeline preserved.

## Incomplete or intentionally deferred

- Six-category model training and evaluation: blocked by unavailable valid training data.
- External intelligence connectors: demonstration-only.
- Live emerging-threat intelligence: not connected; only Firestore record summaries are implemented.
- Firestore cloud read/write end-to-end verification: Admin initialization is locally verified, but a live collection read requires reachable Firebase network access and valid deployed rules.

## Verification commands

```powershell
npm.cmd run build --prefix frontend
npm.cmd run lint --prefix frontend
backend\.venv\Scripts\python.exe -m compileall -q backend\app backend\scripts
```

## Production deployment

The frontend and backend are deployed separately. Do not put the Firebase Admin
service-account JSON or the URLhaus Auth-Key in Vercel or in frontend code.

### Deploy the frontend to Vercel

1. Create a Vercel project from this repository.
2. Set the project root to `frontend`.
3. Vercel can use the checked-in `frontend/vercel.json` configuration:
   - Install command: `npm install`
   - Build command: `npm run build`
   - Output directory: `dist`
4. Add these Vercel environment variables for the Production environment:
   - `VITE_FIREBASE_API_KEY`
   - `VITE_FIREBASE_AUTH_DOMAIN`
   - `VITE_FIREBASE_PROJECT_ID=cyberguard-5d546`
   - `VITE_FIREBASE_STORAGE_BUCKET`
   - `VITE_FIREBASE_MESSAGING_SENDER_ID`
   - `VITE_FIREBASE_APP_ID`
   - `VITE_CLASSIFICATION_API_URL=https://<deployed-backend-domain>`
5. Redeploy after changing environment variables. Firebase web configuration values
   are browser identifiers; Admin credentials must never be added here.

### Deploy the Flask backend to a Python host

Render, Railway, Fly.io, or another Python WSGI host can use `backend/Procfile`
and `backend/wsgi.py`:

```text
web: gunicorn --bind 0.0.0.0:$PORT --workers 2 --threads 4 --timeout 120 wsgi:app
```

Configure the service root as `backend`, install from `requirements.txt`, and
provide these server-side environment variables:

- `FIREBASE_PROJECT_ID=cyberguard-5d546`
- `FIREBASE_CREDENTIALS_PATH=/run/secrets/firebase-service-account.json`
- `FRONTEND_ORIGIN=https://<deployed-frontend-domain>`
- `ABUSECH_AUTH_KEY` (secret; URLhaus ingestion only)
- `BACKEND_DEBUG=false`
- URLhaus and Firestore timeout variables from `backend/.env.example`

Upload the Firebase service-account JSON through the host's secret-file or secret
manager facility. Do not commit it, bake it into a public image, or print it in
logs. If the host only supports environment variables, use its encrypted secret
store and follow the provider's JSON-file mounting guidance; do not paste the
private key into source code.

### Deployment verification

After both services are deployed:

```powershell
Invoke-RestMethod https://<deployed-backend-domain>/api/health
```

Confirm the response reports `status: ok`. The ML section must remain
`not_trained` until a genuine six-category dataset has been validated and a
real model artifact has been trained and evaluated. Sign in to the frontend and
verify authenticated Firestore reads. Test classification only after a validated
model exists; test URLhaus ingestion with an authenticated user and confirm the
returned counts and Firestore records.

The backend CORS policy allows only the exact `FRONTEND_ORIGIN` value. Do not use
`*` in production. Firestore rules are deployed separately and are not changed by
these deployment settings.

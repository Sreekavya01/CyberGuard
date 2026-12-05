# CyberGuard Frontend

The frontend is a React 19 + Vite dashboard for the CyberGuard IEEE project, styled as the existing dark security operations console.

## Technologies

- React and React Router
- Vite
- Firebase Authentication and Firestore browser SDK
- Recharts for dashboard visualizations
- Lucide React icons
- Oxlint

## Run locally

From the repository root:

```powershell
npm.cmd install --prefix frontend
npm.cmd run dev --prefix frontend
```

The frontend reads Firebase web-app configuration from `frontend/.env`. The existing `.env` is local-only and must never be committed. Set `VITE_CLASSIFICATION_API_URL` when the Flask backend is not at `http://127.0.0.1:5000`.

Build and lint:

```powershell
npm.cmd run build --prefix frontend
npm.cmd run lint --prefix frontend
```

## Page behavior

- Dashboard, monitoring, alerts, reports, and emerging-threat views use authenticated Firestore data when available.
- Empty collections display clearly labelled demonstration content; sample metrics are not claimed as live intelligence.
- Classification calls the authenticated Flask `/api/classify` endpoint and shows backend/model readiness and error states. It never invents a prediction when no validated model artifact exists.
- Emerging Threats summarizes stored Firestore category concentration when records exist. It distinguishes trend signals from confirmed attacks and does not connect to external feeds.
- Data Sources describes planned/demo connectors; URLhaus, ThreatFox, and VirusTotal are not connected by this MVP.
- Settings provides Firebase provider status and password-link/reset actions. Profile and preference controls remain local UI demonstrations unless explicitly wired to a persistence service.

## Firebase security boundary

The browser contains only Firebase web-app identifiers. Firebase Admin credentials remain in the backend and are never sent to the browser. The backend requires a Firebase ID token before classification and Firestore persistence. Configure Firestore rules to allow only authenticated users to read/write the intended collections; do not make Firestore publicly writable.

## Current ML limitation

The six intended categories remain visible in the UI: DDoS, Botnets, Malware, Phishing, Spam, and Ransomware. No validated six-category model is currently available. UCI SMS contributes Spam only; the Figshare email collection is mixed spam/phishing and needs explicit label policy; and the local Cybersecurity_Dataset.csv is synthetic/example-like. No model accuracy is displayed or claimed.

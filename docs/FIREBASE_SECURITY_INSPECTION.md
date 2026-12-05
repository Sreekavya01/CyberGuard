# Firebase Firestore Security Inspection

Date: 2026-12-05

## Scope

This was a read-only inspection. No Firebase rules were created, changed, or deployed. No credentials were printed or modified.

## Executive finding

Firestore security is **not currently verifiable or complete from this repository**.

The project contains Firebase client configuration and Firebase Admin SDK code, but it contains neither `firestore.rules` nor `firebase.json`. Therefore, the deployed Firestore rules cannot be reviewed or reproduced from source control. The application must not be treated as secure until explicit authenticated-user rules are installed and tested in the Firebase project.

## Firebase-related files found

### Frontend

- `frontend/src/firebase.js` initializes the Firebase Web SDK, Authentication, and Firestore from `VITE_FIREBASE_*` variables.
- `frontend/src/services/authService.js` provides email/password registration and login, Google popup login, password reset, provider linking, auth-state subscription, and logout.
- `frontend/src/services/firestoreService.js` provides Firestore reads, writes, updates, and realtime listeners.
- `frontend/src/App.jsx` subscribes to threats and alerts and displays Firestore, loading, empty, and error states.
- `frontend/src/firestore.css` contains presentation styles only.
- `frontend/.env.example` documents public web-app configuration names.

### Backend

- `backend/app/firebase/admin.py` lazily initializes Firebase Admin, verifies Firebase ID tokens, and creates a Firestore client.
- `backend/app/firebase/threats.py` writes authenticated classification results to `threats`.
- `backend/app/routes/classification.py` validates input, verifies the bearer token, runs the model, and persists the result.
- `backend/app/routes/health.py` reports configuration presence without reading the private key.
- `backend/.env.example` documents the Admin project ID and service-account path.
- `backend/secrets/firebase-service-account.json` exists locally and is protected by `backend/.gitignore`; its contents were not displayed.

### Rules/deployment files

- `firestore.rules`: **not found**.
- `firebase.json`: **not found**.
- No nested copies of either file were found.

The repository therefore has no source-controlled Firestore policy or Firebase CLI deployment configuration.

## Frontend Firestore operations

`frontend/src/services/firestoreService.js` accesses two top-level collections.

### `threats`

- `addThreatRecord(input)`: `addDoc`; adds `createdBy` from the current Firebase user, plus `createdAt` and `updatedAt` server timestamps.
- `getThreatRecords()`: reads the entire collection with `getDocs`.
- `subscribeToThreats(...)`: listens to the entire collection with `onSnapshot`.
- `updateThreatRecord(threatId, updates)`: updates a document by ID. The helper can write `name`, `category`, `source`, `severity`, `status`, `summary`, `isEmerging`, and `updatedAt`.

### `alerts`

- `addAlertRecord(input)`: `addDoc`; adds `createdBy`, `createdAt`, and `updatedAt`.
- `getAlertRecords()`: reads the entire collection with `getDocs`.
- `subscribeToAlerts(...)`: listens to the entire collection with `onSnapshot`.
- `updateAlertRecord(alertId, updates)`: updates `title`, `detail`, `priority`, `read`, and `updatedAt`.

The current UI uses realtime listeners for dashboard, monitoring, emerging-threat, alerts, and reports pages. Reads are not filtered by `createdBy`, so the security rules must either enforce a shared-workspace policy or the code must be changed to query an ownership boundary.

The client helper checks that Firebase is configured, but `addThreatRecord` and `addAlertRecord` do not independently reject a missing current user; they can construct `createdBy: null`. Correct rules must reject these writes.

## Backend Firebase Admin operations

### Authentication

`verify_request_token()` requires an `Authorization: Bearer <Firebase ID token>` header and calls `firebase_admin.auth.verify_id_token`. Missing, malformed, expired, or invalid tokens are rejected.

### Classification write

`POST /api/classify` validates text/source, verifies the Firebase ID token, runs the local model, and writes to `threats` through `ThreatStore` only if a valid model result exists. The backend sets `createdBy` from the verified token UID and does not accept a client-supplied UID for that field. It uses a deterministic hash document ID and atomic create to prevent duplicate writes.

The Admin SDK uses a service-account client. Admin SDK writes bypass Firestore Security Rules, so rules alone cannot protect the backend write path. Backend authorization and data construction must remain strict, and the service account must remain private.

## Required collections and access model

| Collection | Current use | Required access | Current source status |
|---|---|---|---|
| `threats` | Classification results, dashboard/monitoring/reports, status updates | Authenticated users only; ownership or explicitly approved shared-workspace policy; create/update fields restricted | Rules absent; frontend reads entire collection; backend Admin writes |
| `alerts` | Alert inbox and read/unread updates | Authenticated users only; ownership or explicitly approved shared-workspace policy; update fields restricted | Rules absent; frontend reads entire collection |

No other Firestore collection was referenced by the application source inspected.

The project currently has no role/claims or workspace-ID authorization model. `createdBy` is the only ownership field written by the application. Before deploying rules, choose either private per-user data or a shared analyst workspace with explicit membership/custom claims. Do not make all authenticated users able to read every record merely because they are signed in.

## Authentication and ownership validation

### Present protections

- The frontend gates the application on Firebase auth state.
- The backend rejects unauthenticated classification requests.
- Backend `createdBy` is derived from the verified token UID.
- Service-account credentials are kept under an ignored `backend/secrets/` path and are not sent to the browser.
- The frontend uses only `VITE_` web-app configuration values, which are identifiers rather than Admin private-key credentials.

### Missing protections

- No Firestore rules exist in the repository for review or deployment.
- No ownership filter is applied to frontend collection reads/listeners.
- No client-side function-level authentication guard prevents `createdBy: null` writes.
- No workspace membership, role, or custom-claim authorization is implemented.
- No rules constrain which fields a client may create or update.
- No rule-based immutability protects `createdBy`, classifier metadata, or timestamps.
- The backend has no user-scoped Firestore read API; its Admin write path is trusted server code and bypasses rules.

## Security risks

1. **Unknown deployed access policy.** Without source-controlled rules, Firebase Console could still be using permissive/test-mode rules.
2. **Potential cross-user data exposure.** Frontend listeners read entire `threats` and `alerts` collections. If rules allow authenticated collection reads, one user may see another user’s records.
3. **Unrestricted client mutation risk.** If update access is too broad, a client could alter threat category, source, severity, summary, or alert priority/read state for records it does not own.
4. **Null-owner write risk.** Client helpers can send `createdBy: null`; rules must reject such documents, and helpers should also require an authenticated user.
5. **Admin bypass.** Admin SDK writes do not pass through Firestore rules. A compromised backend credential or overly permissive backend route would have broad impact.
6. **Credential handling risk if ignored files are mishandled.** The service account is correctly placed under an ignored secrets path, but it must never be committed, uploaded, logged, or bundled into frontend assets.
7. **No deployment reproducibility.** Without `firebase.json` and rules source, future policy changes cannot be reviewed or reproduced from the repository.
8. **Configuration drift.** Backend CORS origin and Firebase project ID come from local environment files and must be reviewed for production.

## Exactly what must be fixed

1. Decide and document the authorization model: private per-user records or a shared workspace with explicit membership.
2. Add a reviewed `firestore.rules` file. It must require `request.auth != null`, validate `createdBy` on create, prevent ownership changes, restrict fields and types, restrict updates to authorized records, deny deletes unless explicitly approved, and default-deny unspecified paths.
3. Add a reviewed `firebase.json` pointing to the rules file, or document a controlled deployment process if Firebase CLI configuration is kept elsewhere.
4. Align frontend listeners with the chosen policy. For private data, query by owner/workspace and ensure rules permit the same query. For shared data, use a trusted workspace authorization field.
5. Make `addThreatRecord` and `addAlertRecord` fail fast when there is no current Firebase user instead of producing `createdBy: null`.
6. Add Firebase Emulator Suite rules tests for anonymous access, cross-user access, owner access, immutable fields, invalid fields, and unknown paths.
7. Review Admin service-account IAM scope and keep the credential outside source control. Never use Admin credentials in frontend code.
8. Verify Authentication providers, authorized domains, project ID, CORS origin, and production environment values in the intended Firebase project.
9. Test with two controlled users: create, owner read/update, cross-user denial, allowed status/read update, and denied ownership/category tampering.
10. Deploy rules only after those tests pass and record the deployment/version in project documentation.

## Inspection conclusion

The code has a reasonable authentication boundary for backend classification requests and keeps Admin credentials separate from the browser. However, Firestore is not security-complete because there is no inspectable rules policy, no verified ownership boundary for collection listeners, and no automated rules test coverage. The project should not claim that Firestore is private or correctly secured until the fixes above are implemented and verified.


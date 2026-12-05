# Firebase Firestore Security Implementation

Date: 2026-12-05

## Authorization model implemented

The project now uses the requested shared-workspace policy:

- Authenticated Firebase users may read `threats` and `alerts`.
- Unauthenticated users cannot read either collection.
- Browser clients cannot create, update, or delete documents in either collection.
- Trusted Flask Firebase Admin operations remain the write path; Admin SDK calls bypass Firestore Security Rules by design.
- Every other Firestore path is denied by default.

## Changed files

### `firestore.rules`

Added restrictive rules with comments:

- `request.auth != null` is required for reads from `threats` and `alerts`.
- `create`, `update`, and `delete` are explicitly denied for both collections.
- A recursive default-deny rule covers all unspecified collections and documents.

### `firebase.json`

Added Firebase CLI configuration pointing Firestore to the repository rules file:

```json
{
  "firestore": {
    "rules": "firestore.rules"
  }
}
```

### `frontend/src/services/firestoreService.js`

Removed direct client write/update operations:

- Removed `addThreatRecord`.
- Removed `updateThreatRecord`.
- Removed `addAlertRecord`.
- Removed `updateAlertRecord`.
- Preserved `getThreatRecords`, `getAlertRecords`, `subscribeToThreats`, and `subscribeToAlerts` for authenticated dashboard reads.

### `frontend/src/App.jsx`

- Removed imports and calls to client-side threat and alert update functions.
- Threat detail status is now read-only in the browser and explains that updates are backend-managed.
- Live alert records are read-only in the browser and explain that alert updates are backend-managed.
- Existing realtime read, loading, empty, error, and demonstration fallback behavior remains intact.

## Backend preservation

No backend Firebase files were changed. The Flask backend still:

1. Requires a Firebase bearer ID token for `/api/classify`.
2. Verifies the token with Firebase Admin SDK.
3. Derives `createdBy` from the verified Firebase UID.
4. Writes trusted classification records to `threats` through the Admin SDK.

The Admin SDK bypasses Firestore rules, so backend authorization and private service-account handling remain important. The backend does not expose its service-account credential to the frontend.

The backend currently has no alert-write route; `alerts` remains read-only from this frontend and client writes are denied by rules.

## Tests performed

| Test | Result |
|---|---|
| `npm.cmd run build --prefix frontend` | PASS; Vite built 2,839 modules successfully |
| `npm.cmd run lint --prefix frontend` | PASS exit code; three existing non-blocking unused legacy declaration warnings remain |
| `backend\\.venv\\Scripts\\python.exe -m compileall -q backend\\app backend\\scripts` | PASS |
| `firebase.json` JSON parse | PASS |
| Frontend direct-write symbol scan | PASS; no `addDoc`, `updateDoc`, `deleteDoc`, or removed write helper references remain under `frontend/src` |
| Firebase Emulator security tests | NOT RUN; Firebase CLI and emulator test setup are not installed/configured in this project |
| Rules deployment | NOT RUN, as requested |

The frontend build emitted only the existing Vite advisory that the main JavaScript chunk exceeds 500 kB. This is not a Firebase security failure.

The Firestore rules were not claimed as emulator-tested or deployed. Their syntax should be validated with the Firebase CLI/emulator before deployment.

## Manual Firebase Console/configuration still required

1. Confirm the Firebase Console project is the intended CyberGuard project.
2. Confirm Firebase Authentication providers and authorized domains are configured for the deployed frontend.
3. Install/configure the Firebase CLI or Emulator Suite in a controlled development environment.
4. Run emulator tests covering:
   - anonymous read denial for `threats` and `alerts`;
   - authenticated read success for both collections;
   - anonymous and authenticated client create/update/delete denial;
   - default denial for an unknown collection;
   - trusted Flask Admin write success using the private backend credential.
5. Review the rules in the Firebase Console, then deploy them manually with the intended project selected. Deployment was intentionally not performed here.
6. Verify Firestore network access and confirm the dashboard listeners receive records for an authenticated user.

## Security conclusion

The repository now contains a restrictive, default-deny Firestore policy and no longer exposes direct browser write operations. Dashboard reads remain available only to authenticated users. The configuration is ready for controlled emulator validation and manual Firebase deployment, but deployment and production security verification remain outstanding.


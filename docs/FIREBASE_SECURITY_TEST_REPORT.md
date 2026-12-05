# Firebase Firestore Emulator Security Test Report

Date: 2026-12-05

## Test environment

- Node.js: `v24.18.0` — installed.
- npm: `11.16.0` — installed.
- Java: OpenJDK `25.0.1` — installed and accepted by the emulator.
- Firebase CLI: `15.38.1` — executed temporarily with `npx --yes firebase-tools@latest`.
- Firestore Emulator: `cloud-firestore-emulator-v1.22.0` — started locally by Firebase CLI.
- Emulator project ID: `demo-cyberguard-rules`.
- Production deployment: **not performed**.
- Production credentials/data: **not accessed by the test harness**.

The Firebase CLI and the Rules Unit Testing dependencies were kept outside the project’s dependency manifests. The test-only npm packages were installed under the system temporary directory `cyberguard-firestore-emulator-deps`; `package.json` and `package-lock.json` were not changed for Firebase testing.

## Configuration reviewed

- `firestore.rules` contains authenticated reads for `threats` and `alerts`, explicit client write denial, and default denial for all other paths.
- `firebase.json` points the Firestore Emulator/deployment configuration to `firestore.rules`.
- Frontend direct Firestore create/update/delete helpers had already been removed and were confirmed absent from `frontend/src`.

## Emulator test harness

Test file:

- `tests/firestore.rules.test.cjs`

The harness seeded two records through the Rules Unit Testing admin context, then tested unauthenticated and authenticated client contexts against the local Firestore Emulator.

## Security test results

| Test case | Result |
|---|---|
| Unauthenticated user cannot read `threats` | **PASS** |
| Unauthenticated user cannot read `alerts` | **PASS** |
| Authenticated user can read `threats` | **PASS** |
| Authenticated user can read `alerts` | **PASS** |
| Authenticated user cannot create threats directly | **PASS** |
| Authenticated user cannot update alerts directly | **PASS** |
| Authenticated user cannot delete records | **PASS** |
| Unknown collections are denied | **PASS** |

All eight requested security tests executed against the local Firestore Emulator and passed. The emulator logs showed expected `PERMISSION_DENIED` responses for the denied write/delete operations; these are expected results, not test failures.

## Additional project checks

| Check | Result |
|---|---|
| `npm.cmd run build --prefix frontend` | **PASS**; 2,839 modules transformed |
| `npm.cmd run lint --prefix frontend` | **PASS exit code**; three existing non-blocking unused legacy declaration warnings remain |
| `backend\\.venv\\Scripts\\python.exe -m compileall -q backend\\app backend\\scripts` | **PASS** |
| `firebase.json` JSON parse | **PASS** |
| Frontend direct Firestore write scan | **PASS**; no `addDoc`, `updateDoc`, `deleteDoc`, or removed write helper references under `frontend/src` |
| Production Firebase deployment | **NOT RUN** |

The frontend build still emits the existing Vite advisory about the main JavaScript chunk exceeding 500 kB. This does not affect the Firestore security tests.

## Safe CLI usage

Firebase CLI was not added to the project. The safe repeatable local approach is:

```powershell
npx.cmd --yes firebase-tools@latest emulators:exec `
  --only firestore `
  --project demo-cyberguard-rules `
  "node tests/firestore.rules.test.cjs"
```

The test harness requires the temporary `@firebase/rules-unit-testing` and `firebase` packages used during this run. Do not run this command with a production project ID when testing rules.

## Remaining manual work

1. Review the rules in Firebase Console for the intended production project.
2. Confirm Authentication providers and authorized domains.
3. Select the intended production project explicitly before any deployment.
4. Deploy manually only after the reviewed rules are approved.
5. Verify the production dashboard with a controlled authenticated test user.

## Conclusion

**Firestore Emulator security result: PASS — 8/8 requested tests passed.**

The rules were tested locally only. No production rules were deployed, and no production Firebase data was changed.


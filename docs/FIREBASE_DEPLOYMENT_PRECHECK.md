# Firebase Firestore Deployment Precheck

Date: 2026-12-05

## Result

**NOT SAFE TO PROCEED WITH DEPLOYMENT YET.**

The rules and deployment target are correct in source, but the Firebase CLI has no active project and the authenticated CLI account currently reports no accessible Firebase projects. Deployment should remain blocked until the intended account is granted access to `cyberguard-5d546` and the project is explicitly verified.

No deployment, project switch, data change, or rules change was performed.

## 1. Configuration inspection

### `firebase.json`

The file contains only:

```json
{
  "firestore": {
    "rules": "firestore.rules"
  }
}
```

This points Firebase CLI to the repository’s Firestore rules file. It contains no Hosting, Functions, Storage, Realtime Database, App Hosting, or other deployment targets.

### `firestore.rules`

The rules:

- allow reads from `threats` only when `request.auth != null`;
- allow reads from `alerts` only when `request.auth != null`;
- deny browser create, update, and delete operations for both collections;
- deny all unspecified Firestore paths by default.

The policy preserves authenticated dashboard reads, blocks unauthenticated reads, and leaves trusted Flask Admin SDK writes unaffected because Admin SDK requests bypass Firestore Rules.

## 2. Firebase project ID verification

The local environment configuration contains:

- `backend/.env`: `FIREBASE_PROJECT_ID=cyberguard-5d546`
- `frontend/.env`: `VITE_FIREBASE_PROJECT_ID=cyberguard-5d546`

The intended deployment project is therefore `cyberguard-5d546`.

No secrets or credential contents were exposed in this report.

## 3. Firebase CLI status

- Firebase CLI version used: `15.38.1`, invoked temporarily with `npx --yes firebase-tools@latest`.
- Login status: authenticated as `sreekavya0126@gmail.com`.
- Another available CLI account was reported, but it was not selected or changed.
- Active project: **none**. `firebase use` returned `Error: No active project`.
- `.firebaserc`: **not present**.
- `firebase projects:list`: returned **No projects found** for the currently authenticated account.

The CLI account’s access to `cyberguard-5d546` is therefore not verified. The project ID appearing in local application configuration does not prove that the current CLI account can deploy to that Firebase project.

## 4. Deployment scope

The exact rules-only target is:

```text
firestore:rules
```

The configuration contains only Firestore rules, and the deployment command below uses an explicit `--only firestore:rules` filter. It will not deploy frontend assets, backend code, Functions, Storage rules, Hosting, or Firestore indexes.

## 5. Effect on application behavior

### Frontend reads

Authenticated frontend listeners for `threats` and `alerts` remain allowed. Unauthenticated users remain unable to read those collections. Existing frontend direct write/update helpers were removed, so the explicit client write denials do not break the current frontend workflow.

### Backend Admin writes

The Flask backend uses Firebase Admin SDK and verified Firebase ID tokens. Admin SDK writes bypass Firestore Security Rules, so the new client-deny rules do not block trusted backend classification writes. Backend credentials remain private.

### Potential impact

- Any other browser or script that directly writes `threats` or `alerts` will be denied after deployment.
- Any unauthenticated frontend listener will receive permission errors, as intended.
- Any authenticated user can read the shared collections, matching the approved authorization model.

## 6. Exact deployment command

After access and project selection are manually verified, run from the project root:

```powershell
npx.cmd --yes firebase-tools@latest deploy `
  --only firestore:rules `
  --project cyberguard-5d546
```

If Firebase CLI is installed globally, the equivalent is:

```powershell
firebase deploy --only firestore:rules --project cyberguard-5d546
```

Do not omit `--project cyberguard-5d546`, because this repository currently has no `.firebaserc` active-project file.

## 7. Required pre-deployment steps

1. Confirm that the currently authenticated Firebase CLI account has access to the `cyberguard-5d546` Firebase project, or ask the project owner to authenticate the correct account.
2. Re-run `firebase projects:list` and verify that `cyberguard-5d546` appears.
3. Do not run `firebase use --add` or switch accounts unless the project owner explicitly selects the intended account/project.
4. Review the final rules in Firebase Console.
5. Optionally run the local emulator tests again before deployment.
6. Run the exact rules-only command above with the explicit project ID.
7. Verify authenticated frontend reads and backend Admin classification writes after deployment.

## Conclusion

The source configuration is correctly limited to Firestore rules, and the rules are compatible with the current frontend read and backend Admin-write design. However, deployment is **not safe to proceed yet** because the current CLI session has no active project and cannot currently list `cyberguard-5d546`. No production deployment was attempted.


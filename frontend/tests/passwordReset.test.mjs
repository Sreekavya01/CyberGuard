import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

const appSource = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8')
const authSource = readFileSync(new URL('../src/services/authService.js', import.meta.url), 'utf8')
const firebaseSource = readFileSync(new URL('../src/firebase.js', import.meta.url), 'utf8')

test('Settings sends reset mail through the authenticated Firebase user', () => {
  assert.match(appSource, /sendPasswordResetForCurrentUser\(\)/)
  assert.match(appSource, /Firebase accepted the password reset request for \$\{resetEmail\}/)
  assert.match(appSource, /onClick=\{resetPassword\} disabled=\{busy\}/)
  assert.match(authSource, /export async function sendPasswordResetForCurrentUser\(\)/)
  assert.match(authSource, /firebaseAuth\.currentUser\?\.email/)
  assert.match(authSource, /sendPasswordResetEmail\(firebaseAuth, email\)/)
  assert.match(authSource, /return email/)
})

test('password reset failures provide Firebase configuration and delivery guidance', () => {
  assert.match(authSource, /auth\/unauthorized-domain/)
  assert.match(authSource, /auth\/missing-continue-uri/)
  assert.match(authSource, /auth\/invalid-continue-uri/)
  assert.match(authSource, /auth\/quota-exceeded/)
  assert.match(authSource, /auth\/missing-email/)
  assert.match(firebaseSource, /VITE_FIREBASE_AUTH_DOMAIN/)
  assert.match(firebaseSource, /VITE_FIREBASE_PROJECT_ID/)
})

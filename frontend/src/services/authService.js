import {
  createUserWithEmailAndPassword,
  EmailAuthProvider,
  linkWithCredential,
  onAuthStateChanged,
  sendPasswordResetEmail,
  signInWithEmailAndPassword,
  signInWithPopup,
  signOut,
  updatePassword,
} from 'firebase/auth'
import { auth, firebaseProjectId, googleProvider, isFirebaseConfigured } from '../firebase'

const firebaseSetupMessage = 'Firebase is not configured yet. Add the VITE_FIREBASE values from your Firebase web app to frontend/.env.'

function requireFirebaseAuth() {
  if (!isFirebaseConfigured || !auth) {
    throw new Error(firebaseSetupMessage)
  }
  return auth
}

function normalizeEmail(email) {
  return email.trim().toLowerCase()
}

export function getAuthErrorMessage(error) {
  if (error?.message === firebaseSetupMessage) return error.message

  const messages = {
    'auth/email-already-in-use': 'An account already exists with this email address.',
    'auth/invalid-email': 'Enter a valid email address.',
    'auth/invalid-credential': `Firebase could not verify this email/password in project ${firebaseProjectId || 'CyberGuard'}. Confirm that the account exists in Firebase Console > Authentication > Users for this project and was created with Email/Password.`,
    'auth/user-not-found': `No account was found for this email address in project ${firebaseProjectId || 'CyberGuard'}.`,
    'auth/wrong-password': 'Firebase found the account, but the password was rejected. Reset the password in Firebase Authentication or try again.',
    'auth/operation-not-allowed': 'Email/Password sign-in is disabled for the configured Firebase project. Enable it under Authentication > Sign-in method.',
    'auth/invalid-api-key': 'The Firebase API key is invalid for this project. Copy the web app configuration again from Firebase Console > Project settings > Your apps.',
    'auth/api-key-not-valid': 'The Firebase API key is not valid for this project. Copy the web app configuration again from Firebase Console > Project settings > Your apps.',
    'auth/project-not-found': 'The configured Firebase project was not found. Verify VITE_FIREBASE_PROJECT_ID and the web app configuration.',
    'auth/unauthorized-domain': 'This local domain is not authorized for Firebase Authentication. Add localhost under Authentication > Settings > Authorized domains.',
    'auth/weak-password': 'Choose a stronger password with at least 6 characters.',
    'auth/popup-closed-by-user': 'The Google sign-in window was closed before completing sign-in.',
    'auth/popup-blocked': 'Your browser blocked the Google sign-in window. Allow popups and try again.',
    'auth/account-exists-with-different-credential': 'An account already exists with a different sign-in method.',
    'auth/credential-already-in-use': 'This email/password credential is already linked to another Firebase account. Sign in to that account instead of creating a duplicate.',
    'auth/provider-already-linked': 'Email/Password is already linked to this account.',
    'auth/requires-recent-login': 'For security, sign in with Google again before changing account credentials.',
    'auth/too-many-requests': 'Too many attempts. Wait a moment and try again.',
    'auth/network-request-failed': 'A network error occurred. Check your connection and try again.',
  }

  return messages[error?.code] || error?.message || 'Authentication failed. Please try again.'
}

export async function registerUser(email, password) {
  return createUserWithEmailAndPassword(requireFirebaseAuth(), normalizeEmail(email), password)
}

export async function loginUser(email, password) {
  return signInWithEmailAndPassword(requireFirebaseAuth(), normalizeEmail(email), password)
}

export async function signInWithGoogle() {
  const firebaseAuth = requireFirebaseAuth()
  return signInWithPopup(firebaseAuth, googleProvider)
}

export async function sendPasswordReset(email) {
  return sendPasswordResetEmail(requireFirebaseAuth(), normalizeEmail(email))
}

export function getProviderIds(user = getCurrentUser()) {
  return user?.providerData?.map((provider) => provider.providerId) ?? []
}

export function hasPasswordProvider(user = getCurrentUser()) {
  return getProviderIds(user).includes('password')
}

export function hasGoogleProvider(user = getCurrentUser()) {
  return getProviderIds(user).includes('google.com')
}

export async function linkEmailPassword(email, password, user = getCurrentUser()) {
  requireFirebaseAuth()
  if (!user) throw new Error('Sign in with Google before linking Email/Password authentication.')
  if (hasPasswordProvider(user)) return { user }

  const normalizedEmail = normalizeEmail(email || user.email || '')
  if (!normalizedEmail) throw new Error('A verified email address is required to link Email/Password authentication.')

  const credential = EmailAuthProvider.credential(normalizedEmail, password)
  return linkWithCredential(user, credential)
}

export async function updateCurrentUserPassword(password, user = getCurrentUser()) {
  requireFirebaseAuth()
  if (!user) throw new Error('Sign in before changing your password.')
  return updatePassword(user, password)
}

export async function logoutUser() {
  return signOut(requireFirebaseAuth())
}

export function subscribeToAuthState(callback) {
  if (!isFirebaseConfigured || !auth) {
    callback(null)
    return () => {}
  }

  return onAuthStateChanged(auth, callback)
}

export function getCurrentUser() {
  return auth?.currentUser ?? null
}

export async function getCurrentUserIdToken(user = getCurrentUser()) {
  if (!user) {
    throw new Error('Your Firebase session is missing. Please sign in again before using this feature.')
  }

  try {
    // Always ask Firebase for a fresh token. Firebase returns the cached token
    // when it is still valid and refreshes it when it is expired or near expiry.
    const token = await user.getIdToken(true)
    if (!token) throw new Error('Firebase returned an empty ID token.')
    return token
  } catch {
    throw new Error('Your Firebase session has expired or could not be refreshed. Please sign in again.')
  }
}

import {
  collection,
  getDocs,
  onSnapshot,
} from 'firebase/firestore'
import { db, isFirebaseConfigured } from '../firebase'

const firestoreSetupMessage = 'Firebase Firestore is not configured. Add the Firebase web-app values to frontend/.env.'

function requireFirestore() {
  if (!isFirebaseConfigured || !db) throw new Error(firestoreSetupMessage)
  return db
}

function recordsFromSnapshot(snapshot) {
  return snapshot.docs.map((snapshotDoc) => ({ id: snapshotDoc.id, ...snapshotDoc.data() }))
}

export async function getThreatRecords() {
  const firestore = requireFirestore()
  return recordsFromSnapshot(await getDocs(collection(firestore, 'threats')))
}

export async function getAlertRecords() {
  const firestore = requireFirestore()
  return recordsFromSnapshot(await getDocs(collection(firestore, 'alerts')))
}

export function subscribeToThreats(onData, onError) {
  const firestore = requireFirestore()
  return onSnapshot(collection(firestore, 'threats'), (snapshot) => onData(recordsFromSnapshot(snapshot)), onError)
}

export function subscribeToAlerts(onData, onError) {
  const firestore = requireFirestore()
  return onSnapshot(collection(firestore, 'alerts'), (snapshot) => onData(recordsFromSnapshot(snapshot)), onError)
}

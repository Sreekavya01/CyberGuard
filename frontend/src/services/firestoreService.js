import {
  collection,
  getDocs,
  limit,
  onSnapshot,
  orderBy,
  query,
  startAfter,
  where,
} from 'firebase/firestore'
import { db, isFirebaseConfigured } from '../firebase'

const firestoreSetupMessage = 'Firebase Firestore is not configured. Add the Firebase web-app values to frontend/.env.'
export const FIRESTORE_PAGE_SIZE = 100

function requireFirestore() {
  if (!isFirebaseConfigured || !db) throw new Error(firestoreSetupMessage)
  return db
}

function recordsFromSnapshot(snapshot) {
  return snapshot.docs.map((snapshotDoc) => ({ id: snapshotDoc.id, ...snapshotDoc.data() }))
}

function recentQuery(firestore, collectionName) {
  return query(collection(firestore, collectionName), orderBy('createdAt', 'desc'), limit(FIRESTORE_PAGE_SIZE))
}

function categoryQuery(firestore, category) {
  return query(
    collection(firestore, 'threats'),
    where('category', '==', category),
    orderBy('createdAt', 'desc'),
    limit(FIRESTORE_PAGE_SIZE),
  )
}

function sourceQuery(firestore, source) {
  return query(
    collection(firestore, 'threats'),
    where('source', '==', source),
    limit(FIRESTORE_PAGE_SIZE),
  )
}

async function getPage(collectionName, cursor = null) {
  const firestore = requireFirestore()
  const constraints = [orderBy('createdAt', 'desc'), limit(FIRESTORE_PAGE_SIZE)]
  if (cursor) constraints.splice(1, 0, startAfter(cursor))
  const snapshot = await getDocs(query(collection(firestore, collectionName), ...constraints))
  return {
    records: recordsFromSnapshot(snapshot),
    cursor: snapshot.docs.at(-1) || null,
    hasMore: snapshot.size === FIRESTORE_PAGE_SIZE,
  }
}

async function getAllRecords(collectionName) {
  const records = []
  let cursor = null
  let hasMore = true
  while (hasMore) {
    const page = await getPage(collectionName, cursor)
    records.push(...page.records)
    cursor = page.cursor
    hasMore = page.hasMore && Boolean(cursor)
  }
  return records
}

const sharedListeners = {
  threats: { listeners: new Set(), unsubscribe: null, stopTimer: null, records: null },
  alerts: { listeners: new Set(), unsubscribe: null, stopTimer: null, records: null, cursor: null },
}

function subscribeShared(collectionName, onData, onError) {
  const firestore = requireFirestore()
  const entry = sharedListeners[collectionName]
  const listener = { onData, onError }
  if (entry.stopTimer) {
    clearTimeout(entry.stopTimer)
    entry.stopTimer = null
  }
  entry.listeners.add(listener)
  if (entry.records) onData(entry.records)
  if (!entry.unsubscribe) {
    entry.unsubscribe = onSnapshot(
      recentQuery(firestore, collectionName),
      (snapshot) => {
        const records = recordsFromSnapshot(snapshot)
        entry.records = records
        entry.cursor = snapshot.docs.at(-1) || null
        entry.listeners.forEach(({ onData: notify }) => notify(records))
      },
      (error) => entry.listeners.forEach(({ onError: notify }) => notify(error)),
    )
  }
  return () => {
    entry.listeners.delete(listener)
    if (!entry.listeners.size) {
      entry.stopTimer = setTimeout(() => {
        entry.unsubscribe?.()
        entry.unsubscribe = null
        entry.stopTimer = null
        entry.records = null
        entry.cursor = null
      }, 30000)
    }
  }
}

export async function getThreatRecords() {
  return getAllRecords('threats')
}

// Monitoring uses this bounded, category-aware read when a category is selected.
// It avoids scanning the collection while still reaching records older than the
// shared latest-page listener.
export async function getThreatRecordsByCategory(category) {
  const firestore = requireFirestore()
  const snapshot = await getDocs(categoryQuery(firestore, category))
  return recordsFromSnapshot(snapshot)
}

// Emerging Threats needs every record for each integrated source even when the
// shared latest page is occupied by another source. Each source read is paged
// with the single-field equality filter and document cursor, avoiding a
// composite-index dependency. This remains one-shot; it is not a second
// realtime listener.
export async function getThreatRecordsBySource(source) {
  const firestore = requireFirestore()
  const records = []
  let cursor = null
  let hasMore = true
  while (hasMore) {
    const constraints = [where('source', '==', source), limit(FIRESTORE_PAGE_SIZE)]
    if (cursor) constraints.push(startAfter(cursor))
    const snapshot = await getDocs(query(collection(firestore, 'threats'), ...constraints))
    records.push(...recordsFromSnapshot(snapshot))
    cursor = snapshot.docs.at(-1) || null
    hasMore = snapshot.size === FIRESTORE_PAGE_SIZE && Boolean(cursor)
  }
  return records
}

export async function getAlertRecords() {
  return getAllRecords('alerts')
}

export async function getAlertRecordsPage(cursor = null) {
  return getPage('alerts', cursor)
}

export function getAlertPaginationCursor() {
  return sharedListeners.alerts.cursor
}

export function subscribeToThreats(onData, onError) {
  return subscribeShared('threats', onData, onError)
}

export function subscribeToAlerts(onData, onError) {
  return subscribeShared('alerts', onData, onError)
}

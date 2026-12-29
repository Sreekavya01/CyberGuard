import { getCurrentUserIdToken } from './authService'
import { EXPERIMENTAL_ENDPOINTS, isValidExperimentalResponse } from './experimentalRouting'
import { PHISHING_DATABASE_INGEST_ENDPOINT, RANSOMWARE_LIVE_INGEST_ENDPOINT, THREATFOX_INGEST_ENDPOINT } from './sourceRouting'

const classificationApiUrl = import.meta.env.VITE_CLASSIFICATION_API_URL || 'http://127.0.0.1:5000'

async function parseResponse(response) {
  const body = await response.json().catch(() => ({}))
  if (!response.ok) {
    if (response.status === 401 || response.status === 403) {
      const error = new Error('Your Firebase session is no longer valid. Please sign in again and retry.')
      error.status = response.status
      error.details = body
      throw error
    }
    const error = new Error(body.error || `Request failed with HTTP ${response.status}.`)
    error.status = response.status
    error.details = body
    throw error
  }
  return body
}

function validateExperimentalResponse(body, allowedCategories, expectedModelText) {
  if (!isValidExperimentalResponse(body, allowedCategories, expectedModelText)) {
    throw new Error('CyberGuard received an invalid experimental model response. No result was displayed.')
  }
  return body
}

export async function authenticatedFetch(path, options = {}) {
  const request = async (forceRefresh) => {
    const token = await getCurrentUserIdToken(undefined, forceRefresh)
    const headers = new Headers(options.headers || {})
    headers.set('Authorization', `Bearer ${token}`)
    try {
      return await fetch(`${classificationApiUrl.replace(/\/$/, '')}${path}`, { ...options, headers })
    } catch {
      throw new Error('CyberGuard could not reach the backend. Check that the Flask server is running and try again.')
    }
  }

  const response = await request(false)
  if (response.status !== 401) return response
  // A token can be revoked or expire between the cached-token check and
  // backend verification. Refresh once, then let the backend decide.
  return request(true)
}

let categoryCountsSnapshot = { data: null, loading: false, error: null }
let categoryCountsRequest = null
let categoryCountsRetryAt = 0
const categoryCountsListeners = new Set()

function notifyCategoryCounts() {
  categoryCountsListeners.forEach(({ onData, onError }) => {
    if (categoryCountsSnapshot.data) onData(categoryCountsSnapshot.data)
    if (categoryCountsSnapshot.error) onError(categoryCountsSnapshot.error)
  })
}

async function requestCategoryCounts() {
  if (categoryCountsRequest) return categoryCountsRequest
  if (Date.now() < categoryCountsRetryAt) {
    const error = categoryCountsSnapshot.error || new Error('Firestore read quota is temporarily exhausted. Dashboard counts will retry later.')
    categoryCountsSnapshot = { ...categoryCountsSnapshot, loading: false, error }
    notifyCategoryCounts()
    return Promise.reject(error)
  }
  categoryCountsSnapshot = { ...categoryCountsSnapshot, loading: true, error: null }
  notifyCategoryCounts()
  categoryCountsRequest = authenticatedFetch('/api/metrics/category-counts')
    .then(parseResponse)
    .then((data) => {
      categoryCountsSnapshot = { data, loading: false, error: null }
      notifyCategoryCounts()
      return data
    })
    .catch((error) => {
      if (error.details?.metrics_status === 'quota_exceeded') {
        categoryCountsRetryAt = Date.now() + ((Number(error.details.retry_after_seconds) || 60) * 1000)
      }
      categoryCountsSnapshot = { ...categoryCountsSnapshot, loading: false, error }
      notifyCategoryCounts()
      throw error
    })
    .finally(() => { categoryCountsRequest = null })
  return categoryCountsRequest
}

export function subscribeToCategoryCounts(onData, onError = () => {}) {
  const listener = { onData, onError }
  categoryCountsListeners.add(listener)
  if (categoryCountsSnapshot.data) onData(categoryCountsSnapshot.data)
  if (categoryCountsSnapshot.error) onError(categoryCountsSnapshot.error)
  if (!categoryCountsSnapshot.data && !categoryCountsRequest) requestCategoryCounts().catch(() => {})
  return () => categoryCountsListeners.delete(listener)
}

export function refreshCategoryCounts() {
  return requestCategoryCounts()
}

async function completeIngestionWithCountRefresh(result) {
  try {
    await refreshCategoryCounts()
  } catch {
    // The source write already succeeded. Dashboard mount/return will retry counts.
  }
  return result
}

export async function getBackendHealth() {
  const response = await fetch(`${classificationApiUrl.replace(/\/$/, '')}/api/health`)
  return parseResponse(response)
}

export async function classifyThreat(text, source = 'CyberGuard dashboard') {
  if (typeof text !== 'string' || !text.trim()) throw new Error('Enter cybersecurity text to classify.')

  const response = await authenticatedFetch('/api/classify', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text, source }),
  })
  return parseResponse(response)
}

export async function classifyExperimentalAuto(text) {
  if (typeof text !== 'string' || !text.trim()) throw new Error('Enter cybersecurity text to analyze.')
  const malware = await classifyExperimentalMalware(text)
  if (malware.category === 'Malware') return { ...malware, routing: 'malware-detector-first' }
  const message = await classifyExperimentalThreat(text)
  return { ...message, routing: 'malware-detector-first-then-phishing-spam' }
}

export async function classifyExperimentalThreat(text) {
  if (typeof text !== 'string' || !text.trim()) throw new Error('Enter a message or email to analyze.')
  const response = await authenticatedFetch(EXPERIMENTAL_ENDPOINTS.phishingSpam, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text }),
  })
  return validateExperimentalResponse(await parseResponse(response), ['Phishing', 'Spam', 'Unknown/Abstain'], 'Phishing-Spam')
}

export async function classifyExperimentalMalware(text) {
  if (typeof text !== 'string' || !text.trim()) throw new Error('Enter cybersecurity text to analyze.')
  const response = await authenticatedFetch(EXPERIMENTAL_ENDPOINTS.malware, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text }),
  })
  return validateExperimentalResponse(await parseResponse(response), ['Malware', 'Unknown/Abstain'], 'Malware')
}

export async function classifyExperimentalMode(text, mode = 'auto') {
  if (mode === 'malware') return classifyExperimentalMalware(text)
  if (mode === 'phishing-spam') return classifyExperimentalThreat(text)
  return classifyExperimentalAuto(text)
}

export async function ingestUrlhaus() {
  const response = await authenticatedFetch('/api/ingest/urlhaus', {
    method: 'POST',
  })
  return completeIngestionWithCountRefresh(await parseResponse(response))
}

export async function ingestPhishingDatabase() {
  const response = await authenticatedFetch(PHISHING_DATABASE_INGEST_ENDPOINT, {
    method: 'POST',
  })
  return completeIngestionWithCountRefresh(await parseResponse(response))
}

export async function ingestRansomwareLive() {
  const response = await authenticatedFetch(RANSOMWARE_LIVE_INGEST_ENDPOINT, { method: 'POST' })
  return completeIngestionWithCountRefresh(await parseResponse(response))
}

export async function ingestThreatFox() {
  const response = await authenticatedFetch(THREATFOX_INGEST_ENDPOINT, { method: 'POST' })
  return completeIngestionWithCountRefresh(await parseResponse(response))
}

export async function analyzeEmergingThreats(documents) {
  const response = await authenticatedFetch('/api/emerging/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ documents }),
  })
  return parseResponse(response)
}

export async function markAlertRead(alertId) {
  const response = await authenticatedFetch(`/api/alerts/${encodeURIComponent(alertId)}/read`, {
    method: 'PATCH',
  })
  return parseResponse(response)
}

export async function saveThreatNote(threatId, note) {
  const response = await authenticatedFetch(`/api/threats/${encodeURIComponent(threatId)}/note`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ note }),
  })
  return parseResponse(response)
}

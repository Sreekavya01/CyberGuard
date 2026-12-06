import { getCurrentUserIdToken } from './authService'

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

async function authenticatedFetch(path, options = {}) {
  const token = await getCurrentUserIdToken()
  const headers = new Headers(options.headers || {})
  headers.set('Authorization', `Bearer ${token}`)

  try {
    return await fetch(`${classificationApiUrl.replace(/\/$/, '')}${path}`, { ...options, headers })
  } catch {
    throw new Error('CyberGuard could not reach the backend. Check that the Flask server is running and try again.')
  }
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

export async function ingestUrlhaus() {
  const response = await authenticatedFetch('/api/ingest/urlhaus', {
    method: 'POST',
  })
  return parseResponse(response)
}

export async function markAlertRead(alertId) {
  const response = await authenticatedFetch(`/api/alerts/${encodeURIComponent(alertId)}/read`, {
    method: 'PATCH',
  })
  return parseResponse(response)
}

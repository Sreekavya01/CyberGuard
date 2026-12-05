import { getCurrentUser } from './authService'

const classificationApiUrl = import.meta.env.VITE_CLASSIFICATION_API_URL || 'http://127.0.0.1:5000'

async function parseResponse(response) {
  const body = await response.json().catch(() => ({}))
  if (!response.ok) {
    const error = new Error(body.error || `Request failed with HTTP ${response.status}.`)
    error.status = response.status
    error.details = body
    throw error
  }
  return body
}

export async function getBackendHealth() {
  const response = await fetch(`${classificationApiUrl.replace(/\/$/, '')}/api/health`)
  return parseResponse(response)
}

export async function classifyThreat(text, source = 'CyberGuard dashboard') {
  const user = getCurrentUser()
  if (!user) throw new Error('Sign in before sending text to the CyberGuard classifier.')
  if (typeof text !== 'string' || !text.trim()) throw new Error('Enter cybersecurity text to classify.')

  const token = await user.getIdToken()
  const response = await fetch(`${classificationApiUrl.replace(/\/$/, '')}/api/classify`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ text, source }),
  })
  return parseResponse(response)
}

export async function ingestUrlhaus() {
  const user = getCurrentUser()
  if (!user) throw new Error('Sign in before fetching URLhaus threats.')

  const token = await user.getIdToken()
  const response = await fetch(`${classificationApiUrl.replace(/\/$/, '')}/api/ingest/urlhaus`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}` },
  })
  return parseResponse(response)
}

export async function markAlertRead(alertId) {
  const user = getCurrentUser()
  if (!user) throw new Error('Sign in before updating an alert.')

  const token = await user.getIdToken()
  const response = await fetch(`${classificationApiUrl.replace(/\/$/, '')}/api/alerts/${encodeURIComponent(alertId)}/read`, {
    method: 'PATCH',
    headers: { Authorization: `Bearer ${token}` },
  })
  return parseResponse(response)
}

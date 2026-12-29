import { authenticatedFetch } from './classificationService'

export async function sendChatMessage(message, history = []) {
  const response = await authenticatedFetch('/api/chat', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ message, history }),
  })
  return response.json().then((body) => {
    if (!response.ok) throw new Error(body.error || `Chat request failed with HTTP ${response.status}.`)
    return body
  })
}

function normalizedText(value) {
  return String(value ?? '').trim().toLowerCase()
}

export function alertIdentity(alert) {
  const source = normalizedText(alert?.source)
  const externalId = alert?.externalId ?? alert?.external_id
  if (source && externalId !== undefined && externalId !== null && String(externalId).trim()) return `source:${source}:external:${String(externalId).trim().toLowerCase()}`
  if (alert?.threatId) return `threat:${String(alert.threatId).trim()}`
  return alert?.id ? `document:${alert.id}` : ''
}

export function dedupeAlerts(alerts) {
  const byIdentity = new Map()
  for (const alert of alerts || []) {
    const identity = alertIdentity(alert)
    if (!identity) continue
    const previous = byIdentity.get(identity)
    if (!previous) {
      byIdentity.set(identity, { ...alert })
      continue
    }
    byIdentity.set(identity, {
      ...previous,
      ...alert,
      read: Boolean(previous.read && alert.read),
      severity: previous.severity && normalizedText(previous.severity) !== 'unknown' ? previous.severity : alert.severity || previous.severity,
      priority: previous.priority && normalizedText(previous.priority) !== 'unknown' ? previous.priority : alert.priority || previous.priority,
    })
  }
  return [...byIdentity.values()]
}

export function alertSeverity(alert) {
  const value = alert?.severity || alert?.priority
  const canonical = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' }
  return canonical[normalizedText(value)] || 'Unknown'
}

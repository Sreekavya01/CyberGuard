const URLHAUS = 'urlhaus'

export const EMERGING_CATEGORY_SOURCES = [
  { category: 'Malware', source: 'URLhaus' },
  { category: 'Phishing', source: 'Phishing.Database' },
  { category: 'Ransomware', source: 'Ransomware.live' },
  { category: 'Botnets', source: 'ThreatFox' },
]

function externalIdOf(record) {
  return record?.externalId ?? record?.external_id
}

export function isVerifiedUrlhausRecord(record) {
  const source = String(record?.source || '').trim().toLowerCase()
  const externalSource = String(record?.externalSource || record?.external_source || '').trim().toLowerCase()
  const externalId = record?.externalId ?? record?.external_id
  const malwareUrl = record?.malwareUrl || record?.malware_url
  return source === URLHAUS
    && externalSource === URLHAUS
    && externalId !== undefined && externalId !== null && String(externalId) !== ''
    && typeof malwareUrl === 'string' && malwareUrl.trim() !== ''
}

export function isVerifiedCategoryRecord(record, category, source) {
  const expected = EMERGING_CATEGORY_SOURCES.find((item) => item.category === category && item.source === source)
  if (!expected || !record || String(record.source || '').trim() !== source) return false
  if (String(record.externalSource || record.external_source || '').trim() !== source) return false
  if (externalIdOf(record) === undefined || externalIdOf(record) === null || String(externalIdOf(record)).trim() === '') return false
  const storedCategory = record.category ?? record.predictedCategory
  return String(storedCategory || '').trim() === category
}

export function countVerifiedCategoryRecords(recordsBySource) {
  return Object.fromEntries(EMERGING_CATEGORY_SOURCES.map(({ category, source }) => {
    const seenDocuments = new Set()
    const seenExternalIds = new Set()
    const records = recordsBySource?.[source] || []
    for (const record of records) {
      if (!isVerifiedCategoryRecord(record, category, source)) continue
      const documentId = record.id ? String(record.id) : ''
      const externalId = String(externalIdOf(record)).trim()
      if (seenDocuments.has(documentId) || seenExternalIds.has(externalId)) continue
      if (documentId) seenDocuments.add(documentId)
      seenExternalIds.add(externalId)
    }
    return [category, seenExternalIds.size]
  }))
}

export function mergeEmergingRecords(sharedRecords, sourceRecords) {
  const merged = new Map()
  for (const record of [...(sharedRecords || []), ...(sourceRecords || [])]) {
    if (record?.id) merged.set(record.id, record)
  }
  return [...merged.values()]
}

export function recordProvenance(record) {
  if (isVerifiedUrlhausRecord(record)) return { kind: 'Verified URLhaus', verified: true }
  const source = String(record?.source || '').trim()
  const lower = source.toLowerCase()
  if (lower.includes('demo') || lower.includes('sample')) return { kind: 'Demo record', verified: false }
  if (lower.includes('test')) return { kind: 'Test record', verified: false }
  if (source) return { kind: `Unverified source: ${source}`, verified: false }
  return { kind: 'Manual or unknown source', verified: false }
}

export function observationDate(record) {
  return record?.detectionDate || record?.detectedAt || record?.observedAt || null
}

export function toEmergingDocument(record) {
  const observed = observationDate(record)
  const text = [record.text, record.summary, record.description, record.threat, record.tags]
    .filter((value) => value !== undefined && value !== null && value !== '')
    .map((value) => Array.isArray(value) ? value.join(' ') : String(value))
    .join(' ')
  return {
    id: record.id,
    text,
    source: record.source,
    externalSource: record.externalSource || record.external_source,
    externalId: record.externalId ?? record.external_id,
    malwareUrl: record.malwareUrl || record.malware_url,
    observedAt: observed && typeof observed?.toDate === 'function' ? observed.toDate().toISOString() : observed ? new Date(observed).toISOString() : null,
  }
}

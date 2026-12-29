const CATEGORY_ALIASES = {
  malware: 'Malware',
  phishing: 'Phishing',
  ransomware: 'Ransomware',
  botnet: 'Botnets',
  botnets: 'Botnets',
  spam: 'Spam',
}

const CATEGORY_FIELDS = [
  'category', 'predictedCategory', 'threatCategory', 'categoryName',
  'threat_category', 'threatType', 'threat_type', 'threat',
]

const SEARCH_FIELDS = [
  'id', 'threatId', 'externalId', 'name', 'threatName', 'title',
  'malwareUrl', 'url', 'domain', 'host', 'ioc', 'indicator',
  'description', 'summary', 'source', 'externalSource', 'category',
  'predictedCategory', 'categoryName', 'threat_category', 'threatType', 'threat_type', 'threat',
]

function compactKey(value) {
  return String(value || '').trim().toLowerCase().replace(/[^a-z0-9]+/g, '')
}

function categoryText(value) {
  if (value == null) return ''
  if (typeof value === 'object') return value.name || value.label || value.category || value.type || ''
  return String(value)
}

export function parseThreatDate(value) {
  if (value == null || value === '') return null
  if (typeof value?.toDate === 'function') return parseThreatDate(value.toDate())
  if (typeof value === 'object' && Number.isFinite(Number(value.seconds))) {
    return new Date(Number(value.seconds) * 1000 + (Number(value.nanoseconds) || 0) / 1000000)
  }
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value
  if (typeof value === 'number' || (typeof value === 'string' && /^\d+(?:\.\d+)?$/.test(value.trim()))) {
    const numeric = Number(value)
    const milliseconds = numeric < 100000000000 ? numeric * 1000 : numeric
    const date = new Date(milliseconds)
    return Number.isNaN(date.getTime()) ? null : date
  }
  const text = String(value).trim()
  const dateOnly = /^(\d{4})-(\d{2})-(\d{2})$/.exec(text)
  if (dateOnly) return new Date(Number(dateOnly[1]), Number(dateOnly[2]) - 1, Number(dateOnly[3]))
  const date = new Date(text)
  return Number.isNaN(date.getTime()) ? null : date
}

export function threatDateKey(record, fields = ['detectionDate', 'detectedAt', 'createdAt', 'updatedAt']) {
  for (const field of fields) {
    const date = parseThreatDate(record?.[field])
    if (date) return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`
  }
  return null
}

export function isThreatOnDate(record, selectedDate, fields) {
  return !selectedDate || threatDateKey(record, fields) === selectedDate
}

export function normalizeThreatCategory(value) {
  const trimmed = categoryText(value).trim()
  const key = compactKey(trimmed)
  if (CATEGORY_ALIASES[key]) return CATEGORY_ALIASES[key]
  if (key.includes('malware')) return 'Malware'
  if (key.includes('phishing')) return 'Phishing'
  if (key.includes('ransomware')) return 'Ransomware'
  if (key.includes('botnet')) return 'Botnets'
  if (key.includes('spam')) return 'Spam'
  return trimmed || 'Unclassified'
}

export function threatCategoryValue(record) {
  for (const field of CATEGORY_FIELDS) {
    const value = record?.[field]
    if (value != null && categoryText(value).trim()) return value
  }
  return ''
}

export function mergeThreatRecords(...recordSets) {
  return [...new Map(recordSets.flat().map((record) => [record.id, record])).values()]
}

export function selectMonitoringRecords({ realtimeRecords = [], category = 'All categories', categoryRecordsByName = {}, allCategories = [] } = {}) {
  const requestedRecords = category === 'All categories'
    ? allCategories.flatMap((name) => categoryRecordsByName[name] || [])
    : categoryRecordsByName[category] || []
  return mergeThreatRecords(realtimeRecords, requestedRecords)
}

function stringifySearchValue(value) {
  if (value == null) return ''
  if (typeof value === 'object') return JSON.stringify(value)
  return String(value)
}

export function threatSearchText(record) {
  return SEARCH_FIELDS.map((field) => stringifySearchValue(record?.[field])).filter(Boolean).join(' ').toLowerCase()
}

export function filterThreatRecords(records, { query = '', category = 'All categories', severity = 'All severities' } = {}) {
  const search = String(query || '').trim().toLowerCase()
  const selectedCategory = normalizeThreatCategory(category)
  const allCategories = compactKey(category) === 'allcategories'
  return records.filter((record) => {
    const matchesSearch = !search || threatSearchText(record).includes(search)
    const matchesCategory = allCategories || normalizeThreatCategory(threatCategoryValue(record)) === selectedCategory
    const matchesSeverity = severity === 'All severities' || compactKey(record.severity) === compactKey(severity)
    return matchesSearch && matchesCategory && matchesSeverity
  })
}

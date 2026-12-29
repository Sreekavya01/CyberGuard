import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

import { endpointForExperimentalMode, EXPERIMENTAL_ENDPOINTS, isValidExperimentalResponse } from '../src/services/experimentalRouting.js'
import { countVerifiedCategoryRecords, isVerifiedCategoryRecord, isVerifiedUrlhausRecord, mergeEmergingRecords, recordProvenance, toEmergingDocument } from '../src/services/emergingData.js'
import { threatDetailPath } from '../src/services/threatNavigation.js'
import { PHISHING_DATABASE_INGEST_ENDPOINT, RANSOMWARE_LIVE_INGEST_ENDPOINT, THREATFOX_INGEST_ENDPOINT } from '../src/services/sourceRouting.js'
import { alertSeverity, dedupeAlerts } from '../src/services/alertUtils.js'

test('explicit modes map to their separate backend endpoints', () => {
  assert.equal(endpointForExperimentalMode('phishing-spam'), EXPERIMENTAL_ENDPOINTS.phishingSpam)
  assert.equal(endpointForExperimentalMode('malware'), EXPERIMENTAL_ENDPOINTS.malware)
})

test('auto mode checks Malware before Phishing-Spam', () => {
  assert.deepEqual(endpointForExperimentalMode('auto'), [EXPERIMENTAL_ENDPOINTS.malware, EXPERIMENTAL_ENDPOINTS.phishingSpam])
})

test('response handling rejects a Spam response from the Malware detector', () => {
  assert.equal(isValidExperimentalResponse({ category: 'Spam', model_name: 'Experimental Phishing-Spam TF-IDF LinearSVC' }, ['Malware', 'Unknown/Abstain'], 'Malware'), false)
  assert.equal(isValidExperimentalResponse({ category: 'Unknown/Abstain', model_name: 'Experimental Malware-vs-background TF-IDF LinearSVC' }, ['Malware', 'Unknown/Abstain'], 'Malware'), true)
})

test('Emerging Threats accepts only records with verified URLhaus provenance', () => {
  const record = { id: 'threat-1', source: 'URLhaus', externalSource: 'URLhaus', externalId: 17, malwareUrl: 'https://example.test/a', summary: 'malware download', detectionDate: '2026-12-08T10:00:00Z' }
  assert.equal(isVerifiedUrlhausRecord(record), true)
  assert.equal(recordProvenance(record).kind, 'Verified URLhaus')
  assert.equal(toEmergingDocument(record).observedAt, '2026-12-08T10:00:00.000Z')
  assert.equal(isVerifiedUrlhausRecord({ ...record, source: 'Manual' }), false)
  assert.equal(isVerifiedUrlhausRecord({ ...record, source: 'ThreatFox' }), false)
  assert.equal(isVerifiedUrlhausRecord({ ...record, externalSource: 'ThreatFox' }), false)
})

test('Emerging category counts validate source and category and deduplicate records', () => {
  const valid = (id, category, source, externalId = id) => ({ id, category, source, externalSource: source, externalId })
  const recordsBySource = {
    URLhaus: [valid('mal-1', 'Malware', 'URLhaus'), valid('mal-1', 'Malware', 'URLhaus', 999), valid('mal-2', 'Phishing', 'URLhaus')],
    'Phishing.Database': [valid('phish-1', 'Phishing', 'Phishing.Database'), valid('phish-2', 'Phishing', 'Other'), valid('phish-3', 'Malware', 'Phishing.Database')],
    'Ransomware.live': [valid('ransom-1', 'Ransomware', 'Ransomware.live')],
    ThreatFox: [valid('bot-1', 'Botnets', 'ThreatFox'), valid('bot-2', 'Botnets', 'ThreatFox', 'shared-id'), valid('bot-3', 'Botnets', 'ThreatFox', 'shared-id')],
  }
  assert.equal(isVerifiedCategoryRecord(recordsBySource.URLhaus[0], 'Malware', 'URLhaus'), true)
  assert.equal(isVerifiedCategoryRecord(recordsBySource.URLhaus[2], 'Malware', 'URLhaus'), false)
  assert.deepEqual(countVerifiedCategoryRecords(recordsBySource), { Malware: 1, Phishing: 1, Ransomware: 1, Botnets: 2 })
})

test('Emerging category counts exclude records with missing verification metadata', () => {
  assert.deepEqual(countVerifiedCategoryRecords({
    URLhaus: [{ id: 'mal-1', category: 'Malware', source: 'URLhaus', externalId: 1 }],
    'Phishing.Database': [{ id: 'phish-1', category: 'Phishing', source: 'Phishing.Database', externalSource: 'Phishing.Database' }],
    'Ransomware.live': [{ id: 'ransom-1', category: 'Ransomware', source: 'Ransomware.live', externalSource: 'Ransomware.live', externalId: '' }],
    ThreatFox: [{ id: 'bot-1', category: 'Botnets', source: 'ThreatFox', externalSource: 'ThreatFox', externalId: 1 }],
  }), { Malware: 0, Phishing: 0, Ransomware: 0, Botnets: 1 })
})

test('alert counts deduplicate by source and external threat ID and preserve unread state', () => {
  const alerts = dedupeAlerts([
    { id: 'alert-a', source: 'URLhaus', externalId: 12, read: true, priority: 'Unknown' },
    { id: 'alert-b', source: 'URLhaus', externalId: 12, read: false, severity: 'Critical', priority: 'Critical' },
    { id: 'alert-c', source: 'ThreatFox', externalId: 12, read: false, priority: 'High' },
  ])
  assert.equal(alerts.length, 2)
  assert.equal(alerts.filter((alert) => !alert.read).length, 2)
  assert.equal(alerts.find((alert) => alert.source === 'URLhaus').priority, 'Critical')
  assert.equal(alertSeverity({ priority: 'not-a-severity' }), 'Unknown')
})

test('Emerging Threats merges bounded URLhaus records with the realtime page by document ID', () => {
  const shared = [{ id: 'threatfox-1', source: 'ThreatFox' }, { id: 'urlhaus-1', source: 'URLhaus', version: 'shared' }]
  const urlhaus = [{ id: 'urlhaus-1', source: 'URLhaus', version: 'queried' }, { id: 'urlhaus-2', source: 'URLhaus' }]
  const merged = mergeEmergingRecords(shared, urlhaus)
  assert.deepEqual(merged.map((record) => record.id), ['threatfox-1', 'urlhaus-1', 'urlhaus-2'])
  assert.equal(merged.find((record) => record.id === 'urlhaus-1').version, 'queried')
})

test('Emerging Threats uses a bounded source query without a composite ordering dependency', () => {
  const firestoreSource = readFileSync(new URL('../src/services/firestoreService.js', import.meta.url), 'utf8')
  const sourceQuery = firestoreSource.match(/function sourceQuery\(firestore, source\) \{([\s\S]*?)\n\}/)?.[1] || ''
  assert.match(sourceQuery, /where\('source', '==', source\)/)
  assert.match(sourceQuery, /limit\(FIRESTORE_PAGE_SIZE\)/)
  assert.doesNotMatch(sourceQuery, /orderBy\(/)
})

test('Emerging Threats prepares the frontend text payload with fallback fields', () => {
  const document = toEmergingDocument({
    id: 'urlhaus-1',
    source: 'URLhaus',
    externalSource: 'URLhaus',
    externalId: 1,
    malwareUrl: 'https://example.test/a',
    text: 'frontend prepared text',
    summary: 'summary fallback',
    threat: 'malware_download',
    tags: ['botnet', 'powershell'],
  })
  assert.equal(document.text, 'frontend prepared text summary fallback malware_download botnet powershell')
  assert.equal(document.externalId, 1)
  assert.equal(document.malwareUrl, 'https://example.test/a')
})

test('Live Threat Monitoring opens the selected record detail path', () => {
  assert.equal(threatDetailPath({ id: 'threat-a' }), '/threat/threat-a')
  assert.equal(threatDetailPath({ id: 'threat-b' }), '/threat/threat-b')
  assert.notEqual(threatDetailPath({ id: 'threat-a' }), threatDetailPath({ id: 'threat-b' }))
})

test('Phishing.Database uses the protected ingestion endpoint', () => {
  assert.equal(PHISHING_DATABASE_INGEST_ENDPOINT, '/api/ingest/phishing-database')
})

test('Ransomware.live uses the protected ingestion endpoint', () => {
  assert.equal(RANSOMWARE_LIVE_INGEST_ENDPOINT, '/api/ingest/ransomware-live')
})

test('ThreatFox uses the protected ingestion endpoint', () => {
  assert.equal(THREATFOX_INGEST_ENDPOINT, '/api/ingest/threatfox')
})

test('Data Sources renders ThreatFox as an ingestion card instead of a demo source', () => {
  const appSource = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8')
  assert.match(appSource, /function ThreatFoxSource\(\)/)
  assert.match(appSource, /Fetch ThreatFox/)
  assert.doesNotMatch(appSource, /\['ThreatFox', 'IOC sharing and community threat observations\.'/)
})

test('all successful ingestion services refresh shared category counts', () => {
  const serviceSource = readFileSync(new URL('../src/services/classificationService.js', import.meta.url), 'utf8')
  const ingestionFunctions = ['ingestUrlhaus', 'ingestPhishingDatabase', 'ingestRansomwareLive', 'ingestThreatFox']
  for (const functionName of ingestionFunctions) {
    const functionStart = serviceSource.indexOf(`export async function ${functionName}`)
    const functionEnd = serviceSource.indexOf('\n}\n', functionStart)
    assert.notEqual(functionStart, -1)
    assert.match(serviceSource.slice(functionStart, functionEnd), /completeIngestionWithCountRefresh/)
  }
})

test('Emerging Threats distinguishes potential topic signals from stored emerging flags', () => {
  const appSource = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8')
  assert.match(appSource, /potentialIncreasingTopicCount/)
  assert.match(appSource, /potential_increasing_topics/)
  assert.match(appSource, /topic\.model} topic \{topic\.topic_id \+ 1\}/)
  assert.match(appSource, /Keywords: \{topic\.terms\.join/)
  assert.match(appSource, /record\.isEmerging/)
})

test('Dashboard preserves live data on refresh errors and refreshes on focus', () => {
  const appSource = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8')
  const serviceSource = readFileSync(new URL('../src/services/classificationService.js', import.meta.url), 'utf8')
  assert.match(appSource, /records: current\.records/)
  assert.match(appSource, /window\.addEventListener\('focus'/)
  assert.match(appSource, /visibilitychange/)
  assert.match(appSource, /countsUnavailable/)
  assert.match(serviceSource, /headers\.set\('Authorization', `Bearer \$\{token\}`\)/)
  assert.match(serviceSource, /authenticatedFetch\('\/api\/metrics\/category-counts'\)/)
})

test('Firestore dashboard listeners are shared and quota retries are bounded', () => {
  const firestoreSource = readFileSync(new URL('../src/services/firestoreService.js', import.meta.url), 'utf8')
  const serviceSource = readFileSync(new URL('../src/services/classificationService.js', import.meta.url), 'utf8')
  assert.match(firestoreSource, /const sharedListeners/)
  assert.match(firestoreSource, /entry\.unsubscribe = onSnapshot/)
  assert.match(serviceSource, /categoryCountsRetryAt/)
  assert.match(serviceSource, /metrics_status === 'quota_exceeded'/)
})

test('Firestore live listeners and report reads use cursor pagination', () => {
  const firestoreSource = readFileSync(new URL('../src/services/firestoreService.js', import.meta.url), 'utf8')
  assert.match(firestoreSource, /FIRESTORE_PAGE_SIZE = 100/)
  assert.match(firestoreSource, /orderBy\('createdAt', 'desc'\)/)
  assert.match(firestoreSource, /limit\(FIRESTORE_PAGE_SIZE\)/)
  assert.match(firestoreSource, /startAfter\(cursor\)/)
})

test('Alerts keep the realtime head and expose cursor pagination for older pages', () => {
  const firestoreSource = readFileSync(new URL('../src/services/firestoreService.js', import.meta.url), 'utf8')
  const appSource = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8')
  assert.match(firestoreSource, /entry\.cursor = snapshot\.docs\.at\(-1\) \|\| null/)
  assert.match(firestoreSource, /export async function getAlertRecordsPage\(cursor = null\)/)
  assert.match(firestoreSource, /return getPage\('alerts', cursor\)/)
  assert.match(firestoreSource, /export function getAlertPaginationCursor\(\)/)
  assert.match(appSource, /getAlertRecordsPage\(nextCursor \|\| getAlertPaginationCursor\(\)\)/)
  assert.match(appSource, /setNextCursor\(page\.cursor\)/)
  assert.match(appSource, /setHasMore\(page\.hasMore && Boolean\(page\.cursor\)\)/)
  assert.match(appSource, /Load Older Alerts/)
  assert.match(appSource, /mergeAlertRecords\(records, olderAlerts\)/)
  assert.match(appSource, /byDocumentId = new Map\(\)/)
})

test('Monitoring uses a bounded category-aware query for records outside the latest page', () => {
  const firestoreSource = readFileSync(new URL('../src/services/firestoreService.js', import.meta.url), 'utf8')
  const appSource = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8')
  assert.match(firestoreSource, /where\('category', '==', category\)/)
  assert.match(firestoreSource, /getThreatRecordsByCategory/)
  assert.match(firestoreSource, /limit\(FIRESTORE_PAGE_SIZE\)/)
  assert.match(appSource, /category === 'All categories' \? firestoreMonitoringCategories : \[category\]/)
  assert.match(appSource, /Promise\.all\(missingCategories\.map\(/)
  assert.match(appSource, /selectMonitoringRecords\(/)
  assert.match(appSource, /firestoreMonitoringCategories = \['Malware', 'Phishing', 'Ransomware', 'Botnets', 'Spam'\]/)
})

test('MonitoringFeed renders records with missing fields safely without severity UI', () => {
  const appSource = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8')
  const monitoringFeed = appSource.slice(appSource.indexOf('function MonitoringFeed'), appSource.indexOf('function Classification'))
  assert.match(monitoringFeed, /threat\.status \|\| 'New'/)
  assert.doesNotMatch(monitoringFeed, /severity|Severity|All severities|Critical|High|Medium|Low\b|Unknown/)
})

test('Live Threat Monitoring category dropdown omits Spam without changing supported categories', () => {
  const appSource = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8')
  const monitoringFeed = appSource.slice(appSource.indexOf('function MonitoringFeed'), appSource.indexOf('function Classification'))
  assert.match(appSource, /const monitoringFilterCategories = categories\.filter\(\(item\) => item\.name !== 'Spam'\)/)
  assert.match(monitoringFeed, /All categories.*monitoringFilterCategories\.map/)
  assert.doesNotMatch(monitoringFeed, /categories\.map\(\(item\)/)
  assert.match(appSource, /const categories = \[/)
  assert.match(appSource, /\{ name: 'Spam', model: 'TF-IDF \+ LinearSVC'/)
})

test('Threat details saves authenticated notes to the existing threat document', () => {
  const appSource = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8')
  const serviceSource = readFileSync(new URL('../src/services/classificationService.js', import.meta.url), 'utf8')
  assert.match(appSource, /saveThreatNote\(threat\.id, note\)/)
  assert.match(appSource, /analystNote \|\| ''/)
  assert.match(appSource, /Enter a note before saving\./)
  assert.match(appSource, /Saving note\.\.\./)
  assert.match(serviceSource, /\/api\/threats\/\$\{encodeURIComponent\(threatId\)\}\/note/)
})

test('AI Assistant is routed through the protected chat API without client Gemini secrets', () => {
  const appSource = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8')
  const componentSource = readFileSync(new URL('../src/components/AIAssistant.jsx', import.meta.url), 'utf8')
  const serviceSource = readFileSync(new URL('../src/services/chatService.js', import.meta.url), 'utf8')
  assert.match(appSource, /label: 'AI Assistant'/)
  assert.match(appSource, /path: '\/assistant'/)
  assert.match(appSource, /<AIAssistant \/>/)
  assert.match(componentSource, /What is phishing\?/) 
  assert.match(componentSource, /Shift\+Enter/) 
  assert.match(componentSource, /setMessages\(initialMessage\(\)\)/)
  assert.match(serviceSource, /authenticatedFetch\('\/api\/chat'/)
  assert.doesNotMatch(componentSource, /GEMINI_API_KEY/)
})

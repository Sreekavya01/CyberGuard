import assert from 'node:assert/strict'
import test from 'node:test'

import { filterThreatRecords, isThreatOnDate, normalizeThreatCategory, parseThreatDate, selectMonitoringRecords, threatCategoryValue, threatDateKey } from '../src/services/threatFiltering.js'

const records = [
  { id: 'mal-1', name: 'SocGholish Loader', threat: 'malware_download', source: 'URLhaus', malwareUrl: 'https://evil.example/payload.exe', severity: 'High' },
  { id: 'phish-1', threatName: 'Credential Harvest Kit', predictedCategory: ' phishing-url ', source: 'ThreatFox', description: 'login portal IOC', severity: 'Critical' },
  { id: 'spam-1', title: 'Invoice Promotion', categoryName: 'spam_message', source: 'Dataset', domain: 'bulk.example', severity: 'Low' },
  { id: 'ransom-1', name: 'LockBit Pattern', threat_category: 'ransomware-group', source: 'Dataset', ioc: 'sha256:abc', severity: 'Critical' },
  { id: 'bot-1', name: 'Mirai Variant', threat_type: 'botnet_cc', source: 'VirusTotal', summary: 'IoT scan', severity: 'Medium' },
]

test('normalizes category names without using source names', () => {
  assert.equal(normalizeThreatCategory(' malware '), 'Malware')
  assert.equal(normalizeThreatCategory('PHISHING'), 'Phishing')
  assert.equal(normalizeThreatCategory('botnet'), 'Botnets')
  assert.equal(normalizeThreatCategory('ThreatFox'), 'ThreatFox')
  assert.equal(normalizeThreatCategory('malware_download'), 'Malware')
  assert.equal(normalizeThreatCategory('phishing-url'), 'Phishing')
  assert.equal(normalizeThreatCategory('spam_message'), 'Spam')
  assert.equal(normalizeThreatCategory('ransomware-group'), 'Ransomware')
  assert.equal(threatCategoryValue(records[0]), 'malware_download')
})

test('search is case-insensitive, dynamic-ready, and covers threat fields', () => {
  assert.deepEqual(filterThreatRecords(records, { query: 'PAYLOAD.EXE' }).map((record) => record.id), ['mal-1'])
  assert.deepEqual(filterThreatRecords(records, { query: 'LOGIN PORTAL IOC' }).map((record) => record.id), ['phish-1'])
  assert.deepEqual(filterThreatRecords(records, { query: 'sha256:ABC' }).map((record) => record.id), ['ransom-1'])
  assert.equal(filterThreatRecords(records, { query: '' }).length, records.length)
})

test('category filter returns all six categories and All categories returns all records', () => {
  for (const category of ['Malware', 'Phishing', 'Spam', 'Ransomware', 'Botnets']) {
    const matches = filterThreatRecords(records, { category })
    assert.equal(matches.length, 1)
    assert.equal(normalizeThreatCategory(threatCategoryValue(matches[0])), category)
  }
  assert.equal(filterThreatRecords(records, { category: 'All categories' }).length, 5)
})

test('search, category, and severity filters combine without resetting one another', () => {
  const matches = filterThreatRecords(records, { query: 'virustotal', category: 'Botnets', severity: 'Medium' })
  assert.deepEqual(matches.map((record) => record.id), ['bot-1'])
  assert.equal(filterThreatRecords(records, { query: 'virustotal', category: 'Botnets' }).length, 1)
})

test('default filters show all loaded records, including records with missing fields', () => {
  const loaded = Array.from({ length: 100 }, (_, index) => index === 99 ? { id: 'missing-fields' } : records[index % records.length])
  assert.equal(filterThreatRecords(loaded, { query: '', category: 'All categories', severity: 'All severities' }).length, 100)
})

test('All categories merges bounded category pages with the latest realtime page', () => {
  const latestPage = Array.from({ length: 100 }, (_, index) => ({ id: `bot-${index}`, category: 'Botnets' }))
  const categoryPages = Object.fromEntries(['Malware', 'Phishing', 'Ransomware', 'Botnets', 'Spam'].map((category) => [category, records.filter((record) => normalizeThreatCategory(threatCategoryValue(record)) === category)]))
  const merged = selectMonitoringRecords({ realtimeRecords: latestPage, category: 'All categories', categoryRecordsByName: categoryPages, allCategories: Object.keys(categoryPages) })
  for (const category of Object.keys(categoryPages)) {
    assert.equal(filterThreatRecords(merged, { category }).length, category === 'Botnets' ? 100 : 1)
  }
})

test('switching category selection ignores pages cached for other categories', () => {
  const categoryPages = { Malware: [{ id: 'mal-older', category: 'Malware' }], Phishing: [{ id: 'phish-older', category: 'Phishing' }] }
  const malware = selectMonitoringRecords({ category: 'Malware', categoryRecordsByName: categoryPages })
  const phishing = selectMonitoringRecords({ category: 'Phishing', categoryRecordsByName: categoryPages })
  assert.deepEqual(malware.map((record) => record.id), ['mal-older'])
  assert.deepEqual(phishing.map((record) => record.id), ['phish-older'])
})

test('date filtering handles Firestore timestamps, ISO strings, Unix seconds, milliseconds, and missing dates', () => {
  const fields = ['detectionDate', 'detectedAt', 'createdAt', 'updatedAt']
  const timestamp = { seconds: 1794398400, nanoseconds: 0, toDate: () => new Date(2026, 10, 11, 12) }
  const timestampRecord = { detectionDate: timestamp }
  const isoRecord = { detectedAt: '2026-11-11T06:00:00.000Z' }
  const secondsRecord = { createdAt: 1794398400 }
  const millisecondsRecord = { updatedAt: 1794398400000 }
  const missingRecord = { id: 'no-date' }
  assert.ok(parseThreatDate(timestamp))
  assert.equal(threatDateKey(timestampRecord, fields), '2026-11-11')
  assert.equal(threatDateKey(isoRecord, fields), '2026-11-11')
  assert.ok(parseThreatDate(secondsRecord.createdAt))
  assert.ok(parseThreatDate(millisecondsRecord.updatedAt))
  assert.equal(threatDateKey(missingRecord, fields), null)
  assert.equal(isThreatOnDate(missingRecord, '', fields), true)
  assert.equal(isThreatOnDate(missingRecord, '2026-11-11', fields), false)
})

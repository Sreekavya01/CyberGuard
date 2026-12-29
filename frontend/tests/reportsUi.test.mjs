import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

const appSource = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8')
const appStyles = readFileSync(new URL('../src/App.css', import.meta.url), 'utf8')
const mobileStyles = readFileSync(new URL('../src/mobile-responsive.css', import.meta.url), 'utf8')
const classificationService = readFileSync(new URL('../src/services/classificationService.js', import.meta.url), 'utf8')
const firestoreService = readFileSync(new URL('../src/services/firestoreService.js', import.meta.url), 'utf8')

test('Reports does not render the removed URLhaus intelligence summary', () => {
  assert.doesNotMatch(appSource, /URLhaus intelligence summary/)
  assert.doesNotMatch(appSource, /Distinct hosts|Emerging indicators|No URLhaus records match the selected filters\./)
  assert.doesNotMatch(appStyles, /urlhaus-summary-line|urlhaus-report/)
  assert.doesNotMatch(mobileStyles, /urlhaus-summary-line|urlhaus-report/)
})

test('Reports uses live aggregate counts and keeps the preview bounded', () => {
  assert.match(appSource, /useCategoryCounts\(\)/)
  assert.match(appSource, /Total threats found/)
  assert.match(appSource, /countValue\('Malware'\)/)
  assert.match(appSource, /countValue\('Phishing'\)/)
  assert.match(appSource, /countValue\('Botnets'\)/)
  assert.match(appSource, /countValue\('Ransomware'\)/)
  assert.match(classificationService, /authenticatedFetch\('\/api\/metrics\/category-counts'\)/)
  assert.match(firestoreService, /recentQuery\(firestore, collectionName\)[\s\S]*limit\(FIRESTORE_PAGE_SIZE\)/)
  assert.match(firestoreService, /export async function getThreatRecords\(\) \{[\s\S]*return getAllRecords\('threats'\)/)
  assert.match(appSource, /Promise\.all\(\[getThreatRecords\(\), getAlertRecords\(\)\]\)/)
  assert.match(appSource, /reportSnapshot \? 'Counts are based on every record in the complete report.'/)
})

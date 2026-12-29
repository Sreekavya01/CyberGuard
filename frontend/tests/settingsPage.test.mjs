import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

const appSource = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8')
const settingsSource = appSource.slice(appSource.indexOf('function SettingsPage'))

test('Settings exposes account settings and global preferences without system information', () => {
  assert.match(settingsSource, /Account Settings/)
  assert.match(settingsSource, /settings\.preferences/)
  assert.match(settingsSource, /settings\.theme/)
  assert.match(settingsSource, /settings\.language/)
  assert.match(settingsSource, /value="te"/)
  assert.doesNotMatch(settingsSource, /System Information/)
  assert.doesNotMatch(settingsSource, /<h3>Preferences<\/h3>/)
  assert.doesNotMatch(settingsSource, /Alert Display Preferences/)
  assert.doesNotMatch(settingsSource, /Default landing page/)
  assert.doesNotMatch(settingsSource, /Refresh interval/)
  assert.doesNotMatch(settingsSource, /Daily Report Summary/)
  assert.doesNotMatch(settingsSource, /Critical alert visibility/)
})

test('Settings preserves live authentication controls', () => {
  assert.match(settingsSource, /hasGoogleProvider\(user\)/)
  assert.match(settingsSource, /hasPasswordProvider\(user\)/)
  assert.match(settingsSource, /sendPasswordResetForCurrentUser\(\)/)
  assert.match(settingsSource, /logoutUser\(\)/)
  assert.match(appSource, /cyberguard:settings-updated/)
})

test('Preferences persist and apply globally', () => {
  assert.match(appSource, /APP_PREFERENCES_STORAGE_KEY = 'cyberguard\.preferences'/)
  assert.match(appSource, /document\.documentElement\.dataset\.theme/)
  assert.match(appSource, /document\.documentElement\.lang/)
  assert.match(appSource, /localStorage\.setItem\(APP_PREFERENCES_STORAGE_KEY/)
  assert.match(appSource, /AppPreferencesProvider/)
  assert.match(appSource, /language === 'ta' \|\| language === 'te'/)
  assert.match(appSource, /translations\.te/)
  assert.match(appSource, /telugu: 'తెలుగు'/)
  assert.match(appSource, /<option value="te">\{t\('settings\.telugu'\)\}<\/option>/)
})

test('Light theme preserves the sidebar layout offset and responsive content sizing', () => {
  const cssSource = readFileSync(new URL('../src/App.css', import.meta.url), 'utf8')
  assert.match(cssSource, /html\[data-theme="light"\]\{--sidebar:252px\}/)
  assert.match(cssSource, /html\[data-theme="light"\] \.main\{min-width:0\}/)
  assert.match(cssSource, /html\[data-theme="light"\] \.stats-grid>\*\{min-width:0\}/)
})

test('Header navigation control is visible and contrasted in both themes', () => {
  const headerCss = readFileSync(new URL('../src/header-controls.css', import.meta.url), 'utf8')
  assert.match(headerCss, /\.menu-toggle\s*\{[\s\S]*display:\s*grid/)
  assert.match(headerCss, /html\[data-theme="light"\]\s*\.menu-toggle\s*\{[\s\S]*color:/)
  assert.match(appSource, /className="icon-btn menu-toggle" onClick=\{toggleNavigation\}/)
  assert.match(appSource, /setMobileOpen\(\(current\) => !current\)/)
  assert.match(appSource, /setCollapsed\(\(current\) => !current\)/)
})

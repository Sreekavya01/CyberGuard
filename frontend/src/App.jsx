import { createContext, useContext, useEffect, useRef, useState } from 'react'
import { BrowserRouter, NavLink, Route, Routes, useLocation, useNavigate, useParams } from 'react-router-dom'
import { AreaChart, Area, BarChart, Bar, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Activity, AlertTriangle, Bell, Bot, CheckCircle2, ChevronDown, ChevronLeft, ChevronRight, CircleHelp, Copy, Database, Download, Eye, EyeOff, FileBarChart, FileText, Filter, Globe2, KeyRound, LayoutDashboard, LogOut, Menu, MessageCircle, RotateCcw, Search, Settings, Shield, ShieldAlert, Sparkles, UserRound, X, Zap } from 'lucide-react'
import { isFirebaseConfigured } from './firebase'
import { getAuthErrorMessage, hasGoogleProvider, hasPasswordProvider, linkEmailPassword, loginUser, logoutUser, registerUser, sendPasswordReset, sendPasswordResetForCurrentUser, signInWithGoogle, subscribeToAuthState } from './services/authService'
import { analyzeEmergingThreats, classifyExperimentalMode, getBackendHealth, ingestPhishingDatabase, ingestRansomwareLive, ingestThreatFox, ingestUrlhaus, markAlertRead, refreshCategoryCounts, saveThreatNote, subscribeToCategoryCounts } from './services/classificationService'
import { filterThreatRecords, isThreatOnDate, normalizeThreatCategory, parseThreatDate, selectMonitoringRecords, threatCategoryValue, threatDateKey } from './services/threatFiltering'
import { countVerifiedCategoryRecords, EMERGING_CATEGORY_SOURCES, isVerifiedUrlhausRecord, mergeEmergingRecords, toEmergingDocument } from './services/emergingData'
import { threatDetailPath } from './services/threatNavigation'
import { alertSeverity, dedupeAlerts } from './services/alertUtils'
import { getAlertPaginationCursor, getAlertRecordsPage, getAlertRecords, getThreatRecordsByCategory, getThreatRecordsBySource, getThreatRecords, subscribeToAlerts, subscribeToThreats } from './services/firestoreService'
import AIAssistant from './components/AIAssistant'
import './App.css'
import './header-controls.css'
import './password-fields.css'
import './firestore.css'
import './mobile-responsive.css'

const navItems = [
  { label: 'Dashboard', path: '/', icon: LayoutDashboard }, { label: 'Live Threat Monitoring', path: '/monitoring', icon: Activity },
  { label: 'Threat Classification', path: '/classification', icon: Shield }, { label: 'AI Assistant', path: '/assistant', icon: MessageCircle }, { label: 'Emerging Threats', path: '/emerging', icon: Sparkles },
  { label: 'Alerts & Notifications', path: '/alerts', icon: Bell }, { label: 'Data Sources', path: '/sources', icon: Database },
  { label: 'Reports', path: '/reports', icon: FileBarChart }, { label: 'Settings', path: '/settings', icon: Settings },
]
const sampleThreats = [
  { id: 'CT-24918', name: 'SocGholish Loader', category: 'Malware', source: 'URLhaus', severity: 'Critical', date: 'Dec 04, 2026 · 10:42', status: 'Investigating', summary: 'Malicious JavaScript payload observed on a newly registered domain.' },
  { id: 'CT-24917', name: 'Credential Harvest Kit', category: 'Phishing', source: 'ThreatFox', severity: 'High', date: 'Dec 04, 2026 · 10:31', status: 'Contained', summary: 'A lookalike identity provider page targeting enterprise users.' },
  { id: 'CT-24916', name: 'LockBit Affiliate Pattern', category: 'Ransomware', source: 'Dataset', severity: 'Critical', date: 'Dec 04, 2026 · 09:56', status: 'Investigating', summary: 'Behavioral match for a known ransomware deployment sequence.' },
  { id: 'CT-24915', name: 'Mirai Variant 2026-A', category: 'Botnets', source: 'VirusTotal', severity: 'Medium', date: 'Dec 04, 2026 · 09:41', status: 'Monitoring', summary: 'IoT scanning activity with an uncommon command signature.' },
  { id: 'CT-24913', name: 'Invoice Spam Cluster', category: 'Spam', source: 'Dataset', severity: 'Low', date: 'Dec 04, 2026 · 08:48', status: 'Resolved', summary: 'Repeated invoice-themed messages using the same sender infrastructure.' },
]
const demoThreats = sampleThreats.concat([{ id: 'CT-24912', name: 'PowerShell Beacon', category: 'Malware', source: 'Demo dataset', severity: 'High', date: 'Dec 04, 2026 · 08:12', status: 'Investigating', summary: 'Encoded script execution observed in a demonstration record.' }, { id: 'CT-24911', name: 'Fake Support Campaign', category: 'Phishing', source: 'Demo dataset', severity: 'Medium', date: 'Dec 04, 2026 · 07:48', status: 'Monitoring', summary: 'Social engineering campaign in a demonstration record.' }]).map((record) => ({ ...record, demoDate: '2026-12-04', isDemo: true }))
const activity = [{ day: 'Nov 28', detected: 154, blocked: 112 }, { day: 'Nov 29', detected: 198, blocked: 144 }, { day: 'Nov 30', detected: 176, blocked: 129 }, { day: 'Dec 01', detected: 238, blocked: 187 }, { day: 'Dec 02', detected: 211, blocked: 160 }, { day: 'Dec 03', detected: 284, blocked: 218 }, { day: 'Dec 04', detected: 326, blocked: 266 }]
const distribution = [{ name: 'Malware', value: 35, color: '#43d9ff' }, { name: 'Phishing', value: 25, color: '#8b7cff' }, { name: 'Botnets', value: 16, color: '#f6b75d' }, { name: 'Other', value: 24, color: '#4d6585' }]
const categories = [
  { name: 'Botnets', count: 246, description: 'Networks of compromised devices controlled by a threat actor.', status: 'Trained', statusNote: 'Random Forest network-flow classifier.', scope: 'Network model', icon: Bot, tone: 'amber' },
  { name: 'Malware', count: 524, description: 'Malicious software; an isolated experimental detector is available.', status: 'Trained (Experimental)', statusNote: 'Experimental Malware Detector.', scope: 'Experimental model', icon: ShieldAlert, tone: 'cyan' },
  { name: 'Phishing', count: 387, description: 'Social engineering attempts targeting identities and credentials.', status: 'Trained (Experimental)', statusNote: 'TF-IDF + LinearSVC.', scope: 'Experimental model', icon: Globe2, tone: 'violet' },
  { name: 'Spam', count: 214, description: 'Unsolicited messages used for delivery, fraud, or reconnaissance.', status: 'Trained (Experimental)', statusNote: 'TF-IDF + LinearSVC.', scope: 'Experimental model', icon: FileText, tone: 'slate' },
  { name: 'Ransomware', count: 96, description: 'Extortion activity involving encryption or data exfiltration.', status: 'Trained', statusNote: 'Logistic Regression; test accuracy 97.01%, F1-score 97.23%.', scope: 'Behavioral model', icon: ShieldAlert, tone: 'pink' },
]
const monitoringFilterCategories = categories.filter((item) => item.name !== 'Spam')
const firestoreMonitoringCategories = ['Malware', 'Phishing', 'Ransomware', 'Botnets', 'Spam']
const classificationCategories = [
  { name: 'Malware', model: 'Malware Detector', description: 'Malicious software detection using the trained Malware Detector.', status: 'Trained', statusNote: 'Malware Detector artifact available.', scope: 'Model', icon: ShieldAlert, tone: 'cyan' },
  { name: 'Phishing', model: 'TF-IDF + LinearSVC', description: 'Social engineering attempts targeting identities and credentials.', status: 'Trained', statusNote: 'TF-IDF + LinearSVC artifact available.', scope: 'Model', icon: Globe2, tone: 'violet' },
  { name: 'Spam', model: 'TF-IDF + LinearSVC', description: 'Unsolicited messages used for delivery, fraud, or reconnaissance.', status: 'Trained', statusNote: 'TF-IDF + LinearSVC artifact available.', scope: 'Model', icon: FileText, tone: 'slate' },
  { name: 'Botnets', model: 'Random Forest', description: 'Networks of compromised devices controlled by a threat actor.', status: 'Trained', statusNote: 'Network-flow classifier available.', scope: 'Network model', icon: Bot, tone: 'amber' },
  { name: 'Ransomware', model: 'Logistic Regression', description: 'Extortion activity involving encryption or data exfiltration.', status: 'Trained', statusNote: 'Test accuracy: 97.01% · F1-score: 97.23%.', scope: 'Behavioral model', icon: ShieldAlert, tone: 'pink' },
]
const pageMeta = { '/': ['Dashboard overview', 'Workspace / Dashboard'], '/monitoring': ['Live threat monitoring', 'Workspace / Monitoring'], '/classification': ['Threat classification', 'Workspace / Classification'], '/assistant': ['AI Assistant', 'Workspace / AI Assistant'], '/emerging': ['Emerging threats', 'Workspace / Emerging threats'], '/alerts': ['Alerts & notifications', 'Workspace / Alerts'], '/sources': ['Data sources', 'Workspace / Sources'], '/reports': ['Reports & analytics', 'Workspace / Reports'], '/settings': ['Settings', 'Workspace / Settings'] }
const DashboardMetricsContext = createContext(null)
const SETTINGS_STORAGE_KEY = 'cyberguard.localSettings'
const APP_PREFERENCES_STORAGE_KEY = 'cyberguard.preferences'

const translations = {
  en: {
    nav: { '/': 'Dashboard', '/monitoring': 'Live Threat Monitoring', '/classification': 'Threat Classification', '/assistant': 'AI Assistant', '/emerging': 'Emerging Threats', '/alerts': 'Alerts & Notifications', '/sources': 'Data Sources', '/reports': 'Reports', '/settings': 'Settings' },
    page: { '/': ['Dashboard overview', 'Workspace / Dashboard'], '/monitoring': ['Live threat monitoring', 'Workspace / Monitoring'], '/classification': ['Threat classification', 'Workspace / Classification'], '/assistant': ['AI Assistant', 'Workspace / AI Assistant'], '/emerging': ['Emerging threats', 'Workspace / Emerging threats'], '/alerts': ['Alerts & notifications', 'Workspace / Alerts'], '/sources': ['Data sources', 'Workspace / Sources'], '/reports': ['Reports & analytics', 'Workspace / Reports'], '/settings': ['Settings', 'Workspace / Settings'] },
    settings: { preferences: 'Preferences', theme: 'Theme Preference', language: 'Language', light: 'Light Mode', dark: 'Dark Mode', english: 'English', tamil: 'Tamil', telugu: 'తెలుగు' },
  },
  ta: {
    nav: { '/': 'டாஷ்போர்டு', '/monitoring': 'நேரடி அச்சுறுத்தல் கண்காணிப்பு', '/classification': 'அச்சுறுத்தல் வகைப்படுத்தல்', '/assistant': 'AI உதவியாளர்', '/emerging': 'வளர்ந்து வரும் அச்சுறுத்தல்கள்', '/alerts': 'எச்சரிக்கைகள் மற்றும் அறிவிப்புகள்', '/sources': 'தரவு மூலங்கள்', '/reports': 'அறிக்கைகள்', '/settings': 'அமைப்புகள்' },
    page: { '/': ['டாஷ்போர்டு மேலோட்டம்', 'பணியிடம் / டாஷ்போர்டு'], '/monitoring': ['நேரடி அச்சுறுத்தல் கண்காணிப்பு', 'பணியிடம் / கண்காணிப்பு'], '/classification': ['அச்சுறுத்தல் வகைப்படுத்தல்', 'பணியிடம் / வகைப்படுத்தல்'], '/assistant': ['AI உதவியாளர்', 'பணியிடம் / AI உதவியாளர்'], '/emerging': ['வளர்ந்து வரும் அச்சுறுத்தல்கள்', 'பணியிடம் / வளர்ந்து வரும் அச்சுறுத்தல்கள்'], '/alerts': ['எச்சரிக்கைகள் மற்றும் அறிவிப்புகள்', 'பணியிடம் / எச்சரிக்கைகள்'], '/sources': ['தரவு மூலங்கள்', 'பணியிடம் / மூலங்கள்'], '/reports': ['அறிக்கைகள் மற்றும் பகுப்பாய்வு', 'பணியிடம் / அறிக்கைகள்'], '/settings': ['அமைப்புகள்', 'பணியிடம் / அமைப்புகள்'] },
    settings: { preferences: 'விருப்பங்கள்', theme: 'தோற்ற விருப்பம்', language: 'மொழி', light: 'ஒளி பயன்முறை', dark: 'இருண்ட பயன்முறை', english: 'ஆங்கிலம்', tamil: 'தமிழ்', telugu: 'తెలుగు' },
  },
}

translations.te = {
  nav: { '/': '\u0C21\u0C3E\u0C37\u0C4D\u0C2C\u0C4B\u0C30\u0C4D\u0C21\u0C4D', '/monitoring': '\u0C32\u0C48\u0C35\u0C4D \u0C2E\u0C3E\u0C28\u0C3F\u0C1F\u0C30\u0C3F\u0C02\u0C17\u0C4D', '/classification': '\u0C24\u0C4D\u0C30\u0C46\u0C1F\u0C4D \u0C35\u0C30\u0C4D\u0C17\u0C40\u0C15\u0C30\u0C23', '/assistant': 'AI \u0C38\u0C39\u0C3E\u0C2F\u0C15\u0C41\u0C21\u0C41', '/emerging': '\u0C09\u0C26\u0C4D\u0C2D\u0C35\u0C3F\u0C38\u0C4D\u0C24\u0C41\u0C28\u0C4D\u0C28 \u0C24\u0C4D\u0C30\u0C46\u0C1F\u0C4D\u0C32\u0C41', '/alerts': '\u0C39\u0C46\u0C1A\u0C4D\u0C1A\u0C30\u0C3F\u0C15\u0C32\u0C41 & \u0C28\u0C4B\u0C1F\u0C3F\u0C2B\u0C3F\u0C15\u0C47\u0C37\u0C28\u0C4D\u0C32\u0C41', '/sources': '\u0C21\u0C47\u0C1F\u0C3E \u0C2E\u0C42\u0C32\u0C3E\u0C32\u0C41', '/reports': '\u0C28\u0C3F\u0C35\u0C47\u0C26\u0C3F\u0C15\u0C32\u0C41', '/settings': '\u0C38\u0C46\u0C1F\u0C3F\u0C02\u0C17\u0C4D\u0C38\u0C4D' },
  page: { '/': ['\u0C21\u0C3E\u0C37\u0C4D\u0C2C\u0C4B\u0C30\u0C4D\u0C21\u0C4D', '\u0C35\u0C30\u0C4D\u0C15\u0C38\u0C4D\u0C2A\u0C47\u0C38\u0C4D / \u0C21\u0C3E\u0C37\u0C4D\u0C2C\u0C4B\u0C30\u0C4D\u0C21\u0C4D'], '/monitoring': ['\u0C32\u0C48\u0C35\u0C4D \u0C2E\u0C3E\u0C28\u0C3F\u0C1F\u0C30\u0C3F\u0C02\u0C17\u0C4D', '\u0C35\u0C30\u0C4D\u0C15\u0C38\u0C4D\u0C2A\u0C47\u0C38\u0C4D / \u0C2E\u0C3E\u0C28\u0C3F\u0C1F\u0C30\u0C3F\u0C02\u0C17\u0C4D'], '/classification': ['\u0C24\u0C4D\u0C30\u0C46\u0C1F\u0C4D \u0C35\u0C30\u0C4D\u0C17\u0C40\u0C15\u0C30\u0C23', '\u0C35\u0C30\u0C4D\u0C15\u0C38\u0C4D\u0C2A\u0C47\u0C38\u0C4D / \u0C35\u0C30\u0C4D\u0C17\u0C40\u0C15\u0C30\u0C23'], '/assistant': ['AI \u0C38\u0C39\u0C3E\u0C2F\u0C15\u0C41\u0C21\u0C41', '\u0C35\u0C30\u0C4D\u0C15\u0C38\u0C4D\u0C2A\u0C47\u0C38\u0C4D / AI \u0C38\u0C39\u0C3E\u0C2F\u0C15\u0C41\u0C21\u0C41'], '/emerging': ['\u0C09\u0C26\u0C4D\u0C2D\u0C35\u0C3F\u0C38\u0C4D\u0C24\u0C41\u0C28\u0C4D\u0C28 \u0C24\u0C4D\u0C30\u0C46\u0C1F\u0C4D\u0C32\u0C41', '\u0C35\u0C30\u0C4D\u0C15\u0C38\u0C4D\u0C2A\u0C47\u0C38\u0C4D / \u0C09\u0C26\u0C4D\u0C2D\u0C35\u0C3F\u0C38\u0C4D\u0C24\u0C41\u0C28\u0C4D\u0C28'], '/alerts': ['\u0C39\u0C46\u0C1A\u0C4D\u0C1A\u0C30\u0C3F\u0C15\u0C32\u0C41', '\u0C35\u0C30\u0C4D\u0C15\u0C38\u0C4D\u0C2A\u0C47\u0C38\u0C4D / \u0C39\u0C46\u0C1A\u0C4D\u0C1A\u0C30\u0C3F\u0C15\u0C32\u0C41'], '/sources': ['\u0C21\u0C47\u0C1F\u0C3E \u0C2E\u0C42\u0C32\u0C3E\u0C32\u0C41', '\u0C35\u0C30\u0C4D\u0C15\u0C38\u0C4D\u0C2A\u0C47\u0C38\u0C4D / \u0C2E\u0C42\u0C32\u0C3E\u0C32\u0C41'], '/reports': ['\u0C28\u0C3F\u0C35\u0C47\u0C26\u0C3F\u0C15\u0C32\u0C41', '\u0C35\u0C30\u0C4D\u0C15\u0C38\u0C4D\u0C2A\u0C47\u0C38\u0C4D / \u0C28\u0C3F\u0C35\u0C47\u0C26\u0C3F\u0C15\u0C32\u0C41'], '/settings': ['\u0C38\u0C46\u0C1F\u0C3F\u0C02\u0C17\u0C4D\u0C38\u0C4D', '\u0C35\u0C30\u0C4D\u0C15\u0C38\u0C4D\u0C2A\u0C47\u0C38\u0C4D / \u0C38\u0C46\u0C1F\u0C3F\u0C02\u0C17\u0C4D\u0C38\u0C4D'] },
  settings: { preferences: '\u0C35\u0C3F\u0C30\u0C41\u0C2A\u0C4D\u0C2A\u0C3E\u0C32\u0C41', theme: '\u0C25\u0C40\u0C2E\u0C4D \u0C35\u0C3F\u0C30\u0C41\u0C2A\u0C4D\u0C2A\u0C02', language: '\u0C2D\u0C3E\u0C37', light: '\u0C32\u0C48\u0C1F\u0C4D \u0C2E\u0C4B\u0C21\u0C4D', dark: '\u0C21\u0C3E\u0C30\u0C4D\u0C15\u0C4D \u0C2E\u0C4B\u0C21\u0C4D', english: '\u0C06\u0C02\u0C17\u0C4D\u0C32\u0C02', tamil: '\u0C24\u0C2E\u0C3F\u0C33\u0C02', telugu: '\u0C24\u0C46\u0C32\u0C41\u0C17\u0C41' },
}

function readAppPreference(key, fallback) {
  try { return JSON.parse(window.localStorage.getItem(APP_PREFERENCES_STORAGE_KEY) || 'null')?.[key] || fallback } catch { return fallback }
}

function AppPreferencesProvider({ children }) {
  const [theme, setTheme] = useState(() => readAppPreference('theme', 'dark') === 'light' ? 'light' : 'dark')
  const [language, setLanguage] = useState(() => { const storedLanguage = readAppPreference('language', 'en'); return ['ta', 'te'].includes(storedLanguage) ? storedLanguage : 'en' })
  useEffect(() => {
    const nextTheme = theme === 'light' ? 'light' : 'dark'
    const nextLanguage = language === 'ta' || language === 'te' ? language : 'en'
    document.documentElement.dataset.theme = nextTheme
    document.documentElement.lang = nextLanguage
    try { window.localStorage.setItem(APP_PREFERENCES_STORAGE_KEY, JSON.stringify({ theme: nextTheme, language: nextLanguage })) } catch { /* Browser storage is optional. */ }
  }, [theme, language])
  const t = (key) => key.split('.').reduce((value, part) => value?.[part], translations[language]) || key
  return <AppPreferencesContext.Provider value={{ theme, setTheme, language, setLanguage, t }}>{children}</AppPreferencesContext.Provider>
}

const AppPreferencesContext = createContext(null)
function useAppPreferences() { return useContext(AppPreferencesContext) }

function fallbackDisplayName(user) { return user.displayName || user.email?.split('@')[0] || 'Analyst' }
function readStoredDisplayName(user) {
  try {
    const stored = JSON.parse(window.localStorage.getItem(SETTINGS_STORAGE_KEY) || 'null')
    return stored?.displayName || fallbackDisplayName(user)
  } catch { return fallbackDisplayName(user) }
}

function App() { return <BrowserRouter><AppPreferencesProvider><AuthGate /></AppPreferencesProvider></BrowserRouter> }

function AuthGate() {
  const [user, setUser] = useState(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => subscribeToAuthState((nextUser) => {
    setUser(nextUser)
    setLoading(false)
  }), [])

  if (loading) return <div className="auth-loading"><Shield size={28} /><span>Checking authentication...</span></div>
  if (!user) return <AuthScreen />
  return <Shell user={user} />
}

function PasswordInput({ label, autoComplete, minLength = 6, value, onChange, placeholder, required = true }) {
  const [visible, setVisible] = useState(false)

  return <label className="password-label">{label}<span className="password-input-wrap"><input type={visible ? 'text' : 'password'} autoComplete={autoComplete} minLength={minLength} value={value} onChange={onChange} placeholder={placeholder} required={required} /><button className="password-toggle" type="button" onClick={() => setVisible((current) => !current)} aria-label={visible ? `Hide ${label.toLowerCase()}` : `Show ${label.toLowerCase()}`} title={visible ? 'Hide password' : 'Show password'}>{visible ? <EyeOff size={16} /> : <Eye size={16} />}</button></span></label>
}

function AuthScreen() {
  const [mode, setMode] = useState('login')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [resetMessage, setResetMessage] = useState('')
  const [busy, setBusy] = useState(false)

  const submit = async (event) => {
    event.preventDefault()
    setError('')
    setResetMessage('')
    setBusy(true)
    try {
      if (mode === 'register') await registerUser(email.trim(), password)
      else await loginUser(email.trim(), password)
    } catch (authError) {
      setError(getAuthErrorMessage(authError))
    } finally {
      setBusy(false)
    }
  }

  const googleLogin = async () => {
    setError('')
    setResetMessage('')
    setBusy(true)
    try {
      await signInWithGoogle()
    } catch (authError) {
      setError(getAuthErrorMessage(authError))
    } finally {
      setBusy(false)
    }
  }

  const resetPassword = async () => {
    const normalizedEmail = email.trim().toLowerCase()
    setError('')
    setResetMessage('')
    if (!normalizedEmail) {
      setError('Enter your email address first, then select Forgot password.')
      return
    }

    setBusy(true)
    try {
      await sendPasswordReset(normalizedEmail)
      setResetMessage('If an account uses this email, Firebase sent a password reset link. Check your inbox and spam folder.')
    } catch (authError) {
      setError(getAuthErrorMessage(authError))
    } finally {
      setBusy(false)
    }
  }

  return <div className="auth-screen"><div className="auth-card"><div className="auth-brand"><span className="brand-mark"><Shield size={20} /></span><span className="brand-copy">CYBER<span>GUARD</span></span></div><div className="eyebrow">SECURITY OPERATIONS CONSOLE</div><h1>{mode === 'login' ? 'Welcome back' : 'Create your analyst account'}</h1><p className="auth-subtitle">Sign in to access your CyberGuard threat intelligence workspace.</p>{!isFirebaseConfigured && <div className="auth-setup"><CircleHelp size={16} /><span>Firebase is not configured. Copy <b>frontend/.env.example</b> to <b>frontend/.env</b> and add the web-app values from Firebase Console.</span></div>}{error && <div className="auth-error"><AlertTriangle size={16} />{error}</div>}{resetMessage && <div className="auth-success"><CheckCircle2 size={16} />{resetMessage}</div>}<form onSubmit={submit}><label>Email address<input type="email" autoComplete="email" value={email} onChange={(event) => setEmail(event.target.value)} placeholder="analyst@company.com" required /></label><PasswordInput label="Password" autoComplete={mode === 'login' ? 'current-password' : 'new-password'} value={password} onChange={(event) => setPassword(event.target.value)} placeholder="At least 6 characters" />{mode === 'login' && <button className="forgot-link" type="button" onClick={resetPassword} disabled={busy || !isFirebaseConfigured}>Forgot password?</button>}<button className="primary-btn auth-submit" type="submit" disabled={busy || !isFirebaseConfigured}>{busy ? 'Working...' : mode === 'login' ? 'Sign in' : 'Create account'}</button></form><div className="auth-divider"><span>or continue with</span></div><button className="google-btn" onClick={googleLogin} disabled={busy || !isFirebaseConfigured}><span>G</span> Continue with Google</button><p className="auth-switch">{mode === 'login' ? 'New to CyberGuard?' : 'Already have an account?'} <button onClick={() => { setMode(mode === 'login' ? 'register' : 'login'); setError(''); setResetMessage('') }}>{mode === 'login' ? 'Create an account' : 'Sign in'}</button></p></div></div>
}

function LegacyShell({ user }) {
  const [collapsed, setCollapsed] = useState(false); const [mobileOpen, setMobileOpen] = useState(false); const [query, setQuery] = useState(''); const location = useLocation(); const navigate = useNavigate(); const meta = pageMeta[location.pathname] || ['Threat details', 'Workspace / Threat details']
  const [logoutError, setLogoutError] = useState('')
  const handleLogout = async () => {
    setLogoutError('')
    try { await logoutUser() } catch (authError) { setLogoutError(getAuthErrorMessage(authError)) }
  }
  const displayName = user.displayName || user.email?.split('@')[0] || 'Analyst'
  const initials = displayName.split(/\s+/).map((part) => part[0]).join('').slice(0, 2).toUpperCase()
  return <div className="app-shell">{logoutError && <div className="logout-error"><AlertTriangle size={15} />{logoutError}</div>}<aside className={`sidebar ${collapsed ? 'collapsed' : ''} ${mobileOpen ? 'mobile-open' : ''}`}><div className="brand"><span className="brand-mark"><Shield size={20} /></span><span className="brand-copy">CYBER<span>GUARD</span></span><button className="icon-btn sidebar-close" onClick={() => setMobileOpen(false)}><X size={18} /></button></div><div className="sidebar-label">Command center</div><nav>{navItems.map(({ label, path, icon: Icon }) => <NavLink key={path} to={path} end={path === '/'} onClick={() => setMobileOpen(false)} className={({ isActive }) => isActive ? 'active' : ''}><Icon size={18} /><span>{label}</span>{label === 'Alerts & Notifications' && <i className="nav-count">4</i>}</NavLink>)}</nav><div className="sidebar-bottom"><div className="demo-note"><CircleHelp size={16} /><span><b>Firebase auth active</b><small>{user.email}</small></span></div><NavLink to="/settings"><Settings size={18} /><span>Workspace settings</span></NavLink><button className="logout" onClick={handleLogout}><LogOut size={18} /><span>Log out</span></button></div></aside><main className={`main ${collapsed ? 'sidebar-collapsed' : ''}`}><header className="topbar"><button className="icon-btn menu-toggle" onClick={() => setMobileOpen(true)}><Menu size={21} /></button><div className="crumb"><div className="eyebrow">CYBERGUARD</div><h1>{meta[0]}</h1><div className="breadcrumb">{meta[1]}</div></div><div className="top-actions"><button className="icon-btn notify" onClick={() => navigate('/alerts')} aria-label="Open alerts"><Bell size={19} /><i>4</i></button><div className="date-chip">Dec 04, 2026 <ChevronDown size={14} /></div><div className="profile"><span className="avatar">{initials}</span><span><b>{displayName}</b><small>{user.email}</small></span><ChevronDown size={15} /></div></div></header><div className="page-wrap"><Routes><Route path="/" element={<Dashboard query={query} />} /><Route path="/monitoring" element={<Monitoring query={query} />} /><Route path="/classification" element={<Classification />} /><Route path="/emerging" element={<Emerging />} /><Route path="/alerts" element={<Alerts query={query} />} /><Route path="/sources" element={<Sources />} /><Route path="/reports" element={<Reports />} /><Route path="/settings" element={<SettingsPage user={user} />} /><Route path="/threat/:id" element={<ThreatDetails />} /></Routes></div></main><button className="collapse-btn" onClick={() => setCollapsed(v => !v)} aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}>{collapsed ? <ChevronRight size={17} /> : <ChevronLeft size={17} />}</button></div>
}
function formatHeaderDate(value) {
  if (!value) return 'Select date'
  return new Date(`${value}T00:00:00`).toLocaleDateString('en-IN', { month: 'short', day: '2-digit', year: 'numeric' })
}

function todayInputValue() {
  const today = new Date()
  return `${today.getFullYear()}-${String(today.getMonth() + 1).padStart(2, '0')}-${String(today.getDate()).padStart(2, '0')}`
}

function asDate(value) { return parseThreatDate(value) }

function Shell({ user }) {
  const [collapsed, setCollapsed] = useState(false)
  const [mobileOpen, setMobileOpen] = useState(false)
  const [query, setQuery] = useState('')
  const [dateOpen, setDateOpen] = useState(false)
  const [profileOpen, setProfileOpen] = useState(false)
  const [selectedDate, setSelectedDate] = useState('2026-12-04')
  const [logoutError, setLogoutError] = useState('')
  const [displayName, setDisplayName] = useState(() => readStoredDisplayName(user))
  const { t, language } = useAppPreferences()
  const location = useLocation()
  const navigate = useNavigate()
  const meta = translations[language].page[location.pathname] || ['Threat details', 'Workspace / Threat details']
  const dateRef = useRef(null)
  const profileRef = useRef(null)
  const sidebarRef = useRef(null)
  useEffect(() => {
    const closeMenus = (event) => {
      if (!dateRef.current?.contains(event.target)) setDateOpen(false)
      if (!profileRef.current?.contains(event.target)) setProfileOpen(false)
      if (!sidebarRef.current?.contains(event.target) && !event.target.closest('.menu-toggle')) setMobileOpen(false)
    }
    const closeOnEscape = (event) => {
      if (event.key === 'Escape') {
        setDateOpen(false)
        setProfileOpen(false)
        setMobileOpen(false)
      }
    }
    document.addEventListener('mousedown', closeMenus)
    document.addEventListener('keydown', closeOnEscape)
    return () => {
      document.removeEventListener('mousedown', closeMenus)
      document.removeEventListener('keydown', closeOnEscape)
    }
  }, [])
  useEffect(() => {
    const handleSettingsUpdate = (event) => setDisplayName(event.detail?.displayName || readStoredDisplayName(user))
    window.addEventListener('cyberguard:settings-updated', handleSettingsUpdate)
    return () => window.removeEventListener('cyberguard:settings-updated', handleSettingsUpdate)
  }, [user])
  useEffect(() => {
    document.querySelectorAll('.sidebar nav a span').forEach((element, index) => { element.textContent = t(`nav.${navItems[index]?.path}`) })
  }, [language, t])

  const handleLogout = async () => {
    setLogoutError('')
    try { await logoutUser() } catch (authError) { setLogoutError(getAuthErrorMessage(authError)) }
  }
  const toggleNavigation = () => {
    if (window.matchMedia('(max-width: 850px)').matches) {
      setMobileOpen((current) => !current)
      return
    }
    setCollapsed((current) => !current)
  }
  const initials = displayName.split(/\s+/).map((part) => part[0]).join('').slice(0, 2).toUpperCase()
  const { records: shellAlerts } = useRealtimeAlerts()
  const unreadAlertCount = dedupeAlerts(shellAlerts).filter((alert) => !alert.read).length
  useEffect(() => {
    document.querySelectorAll('.nav-count, .notify i').forEach((element) => { element.textContent = unreadAlertCount ? String(unreadAlertCount) : '' })
  }, [unreadAlertCount])

  return <div className="app-shell">{logoutError && <div className="logout-error"><AlertTriangle size={15} />{logoutError}</div>}<aside ref={sidebarRef} className={`sidebar ${collapsed ? 'collapsed' : ''} ${mobileOpen ? 'mobile-open' : ''}`}><div className="brand"><span className="brand-mark"><Shield size={20} /></span><span className="brand-copy">CYBER<span>GUARD</span></span></div><div className="sidebar-label">Command center</div><nav>{navItems.map(({ label, path, icon: Icon }) => <NavLink key={path} to={path} end={path === '/'} onClick={() => setMobileOpen(false)} className={({ isActive }) => isActive ? 'active' : ''}><Icon size={18} /><span>{label}</span>{label === 'Alerts & Notifications' && <i className="nav-count">4</i>}</NavLink>)}</nav><div className="sidebar-bottom"><div className="demo-note"><CircleHelp size={16} /><span><b>Firebase auth active</b><small>{user.email}</small></span></div><button className="logout" onClick={handleLogout}><LogOut size={18} /><span>Log out</span></button></div></aside>{mobileOpen && <button className="sidebar-backdrop" aria-label="Close sidebar" onClick={() => setMobileOpen(false)} />}
    <main className={`main ${collapsed ? 'sidebar-collapsed' : ''}`}><header className="topbar"><button className="icon-btn menu-toggle" onClick={toggleNavigation} aria-label={window.matchMedia('(max-width: 850px)').matches ? (mobileOpen ? 'Close navigation' : 'Open navigation') : (collapsed ? 'Expand sidebar' : 'Collapse sidebar')} aria-expanded={window.matchMedia('(max-width: 850px)').matches ? mobileOpen : !collapsed}><Menu size={21} /></button><div className="crumb"><div className="eyebrow">CYBERGUARD</div><h1>{meta[0]}</h1><div className="breadcrumb">{meta[1]}</div></div><div className="top-actions"><button className="icon-btn notify" onClick={() => navigate('/alerts')} aria-label="Open alerts"><Bell size={19} /><i>4</i></button><div className="header-menu date-menu" ref={dateRef}><button className="date-chip date-trigger" type="button" onClick={() => { setDateOpen((current) => !current); setProfileOpen(false) }} aria-haspopup="dialog" aria-expanded={dateOpen}>{formatHeaderDate(selectedDate)} <ChevronDown size={14} /></button>{dateOpen && <div className="header-dropdown date-dropdown" role="dialog" aria-label="Date filter"><div className="dropdown-eyebrow">WORKSPACE DATE FILTER</div><h3>Select a date</h3><p>This changes the date shown in the workspace header only.</p><input type="date" value={selectedDate} onChange={(event) => setSelectedDate(event.target.value)} aria-label="Select workspace date" /><button className="text-action" type="button" onClick={() => { setSelectedDate(''); setDateOpen(false) }}>Clear date</button></div>}</div><div className="header-menu profile-menu" ref={profileRef}><button className="profile profile-trigger" type="button" onClick={() => { setProfileOpen((current) => !current); setDateOpen(false) }} aria-haspopup="menu" aria-expanded={profileOpen}><span className="avatar">{initials}</span><span><b>{displayName}</b><small>{user.email}</small></span><ChevronDown size={15} /></button>{profileOpen && <div className="header-dropdown profile-dropdown" role="menu"><div className="profile-dropdown-head"><span className="avatar">{initials}</span><div><b>{displayName}</b><small>{user.email}</small></div></div><div className="profile-account"><span>Account information</span><small>Firebase user ID: {user.uid}</small></div><NavLink to="/settings" onClick={() => setProfileOpen(false)}><Settings size={15} />Workspace settings</NavLink><button type="button" onClick={handleLogout}><LogOut size={15} />Logout</button></div>}</div></div></header><div className="page-wrap"><Routes><Route path="/" element={<Dashboard query={query} />} /><Route path="/monitoring" element={<Monitoring query={query} />} /><Route path="/classification" element={<Classification />} /><Route path="/assistant" element={<AIAssistant />} /><Route path="/emerging" element={<Emerging />} /><Route path="/alerts" element={<Alerts query={query} />} /><Route path="/sources" element={<Sources />} /><Route path="/reports" element={<Reports />} /><Route path="/settings" element={<SettingsPage user={user} />} /><Route path="/threat/:id" element={<ThreatDetails />} /></Routes></div></main></div>
}

function PageIntro({ eyebrow, title, children, action }) { return <div className="page-intro"><div><div className="eyebrow">{eyebrow}</div><h2>{title}</h2><p>{children}</p></div>{action}</div> }
function StatCard({ icon: Icon, label, value, change, caption = 'vs last 7 days', tone }) { const metrics = useContext(DashboardMetricsContext); const displayedValue = label === 'Total threats detected' && metrics?.total != null ? metrics.total : value; return <div className="stat-card"><div className={`stat-icon ${tone}`}><Icon size={19} /></div><div className="stat-copy"><span>{label}</span><strong>{displayedValue}</strong><small className={change.startsWith('-') ? 'down' : ''}>{change} <em>{caption}</em></small></div><div className="sparkline"><span style={{ height: '32%' }} /><span style={{ height: '45%' }} /><span style={{ height: '39%' }} /><span style={{ height: '66%' }} /><span style={{ height: '54%' }} /><span style={{ height: '81%' }} /><span style={{ height: '73%' }} /></div></div> }
function ChartCard({ title, subtitle, children, legend }) { return <div className="panel chart-card"><div className="panel-head"><div><h3>{title}</h3><p>{subtitle}</p></div>{legend && <div className="chart-legend"><span><i className="cyan-dot" />Detected</span><span><i className="violet-dot" />Blocked</span></div>}</div>{children}</div> }
function Severity({ value }) { return <span className={`severity ${value.toLowerCase()}`}><i />{value}</span> }
function useFirestoreRecords(subscribe) {
  const [state, setState] = useState({ records: [], loading: isFirebaseConfigured, error: '' })

  useEffect(() => {
    if (!isFirebaseConfigured) return undefined

    let unsubscribe
    let active = true
    try {
      unsubscribe = subscribe((records) => { if (active) setState({ records, loading: false, error: '' }) }, (error) => { if (active) setState((current) => ({ records: current.records, loading: false, error: getFirestoreErrorMessage(error) })) })
    } catch (error) {
      queueMicrotask(() => { if (active) setState((current) => ({ records: current.records, loading: false, error: getFirestoreErrorMessage(error) })) })
    }

    return () => { active = false; unsubscribe?.() }
  }, [subscribe])

  return state
}

function useRealtimeThreats() { return useFirestoreRecords(subscribeToThreats) }
function useRealtimeAlerts() { return useFirestoreRecords(subscribeToAlerts) }

function useCategoryCounts() {
  const [state, setState] = useState({ data: null, loading: isFirebaseConfigured, error: '' })
  useEffect(() => {
    if (!isFirebaseConfigured) return undefined
    const unsubscribe = subscribeToCategoryCounts(
      (data) => setState({ data, loading: false, error: '' }),
      (error) => setState((current) => ({ ...current, loading: false, error: error.message || 'Unable to load dashboard category counts.' })),
    )
    const refreshOnFocus = () => { refreshCategoryCounts().catch(() => {}) }
    const refreshOnVisibility = () => { if (document.visibilityState === 'visible') refreshOnFocus() }
    window.addEventListener('focus', refreshOnFocus)
    document.addEventListener('visibilitychange', refreshOnVisibility)
    refreshOnFocus()
    return () => {
      unsubscribe()
      window.removeEventListener('focus', refreshOnFocus)
      document.removeEventListener('visibilitychange', refreshOnVisibility)
    }
  }, [])
  return state
}

function useThreatDataSource() {
  const { records, loading, error } = useRealtimeThreats()
  const isDemo = !loading && !error && records.length === 0
  const dataset = isDemo ? demoThreats : sortThreatRecords(records.map(normalizeThreatRecord))
  return { records: dataset, loading, error, isDemo }
}

function sortThreatRecords(records) {
  return [...records].sort((left, right) => {
    const rightTime = asDate(right.detectionDate || right.detectedAt || right.createdAt || right.updatedAt)?.getTime() || 0
    const leftTime = asDate(left.detectionDate || left.detectedAt || left.createdAt || left.updatedAt)?.getTime() || 0
    return rightTime - leftTime
  })
}

function filterThreatDataset(records, selectedDate, isDemo) {
  if (!selectedDate) return records
  return records.filter((record) => isDemo ? record.demoDate === selectedDate : isThreatOnDate(record, selectedDate, ['detectionDate', 'detectedAt', 'createdAt', 'updatedAt']))
}

function getFirestoreErrorMessage(error) {
  if (error?.code === 'permission-denied') return 'Firestore denied access. Check your authenticated-user Firestore rules; no public access was enabled by this app.'
  if (error?.code === 'failed-precondition') return 'Firestore needs an index or has a configuration issue. Check the Firebase Console error details.'
  if (error?.message) return error.message
  return 'Unable to read Firestore data. Check your connection and Firebase rules.'
}

function formatFirestoreDate(value) {
  if (!value) return 'Timestamp pending'
  const date = typeof value?.toDate === 'function' ? value.toDate() : value instanceof Date ? value : new Date(value)
  if (Number.isNaN(date.getTime())) return String(value)
  return date.toLocaleString('en-IN', { month: 'short', day: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' })
}

function getUrlHostname(value) {
  try { return new URL(value).hostname }
  catch { return value }
}

function shortenThreatUrl(value) {
  if (!value || value.length <= 96) return value
  try {
    const url = new URL(value)
    const filename = url.pathname.split('/').filter(Boolean).pop() || ''
    return `${url.protocol}//${url.host}/.../${filename || 'resource'}`
  } catch {
    return `${value.slice(0, 42)}...${value.slice(-42)}`
  }
}

function normalizeThreatRecord(record) {
  const category = normalizeThreatCategory(threatCategoryValue(record))
  const source = record.source || 'Firestore'
  const urlhausUrl = source === 'URLhaus' ? record.malwareUrl : ''
  const urlhausHost = urlhausUrl ? getUrlHostname(urlhausUrl) : ''
  return { ...record, name: record.name || record.threatName || urlhausHost || record.malwareUrl || record.host || `URLhaus record ${record.externalId || record.id}`, category, source, severity: record.severity || 'Unknown', malwareUrlDisplay: urlhausUrl ? shortenThreatUrl(urlhausUrl) : '', date: formatFirestoreDate(record.detectionDate || record.detectedAt || record.createdAt || record.updatedAt), status: record.status || 'New', summary: record.summary || record.description || 'No description provided.', isFirestore: true, isEmerging: Boolean(record.isEmerging) || category.toLowerCase() === 'emerging threats' }
}

function normalizeAlertRecord(record) { const severity = alertSeverity(record); return { ...record, title: record.title || 'Untitled Firestore alert', detail: record.detail || record.description || 'No alert details provided.', severity, priority: severity, time: formatFirestoreDate(record.createdAt || record.updatedAt), read: Boolean(record.read), isFirestore: true } }

function mergeAlertRecords(...recordSets) {
  const byDocumentId = new Map()
  recordSets.flat().forEach((alert) => {
    if (!alert?.id) return
    byDocumentId.set(alert.id, { ...byDocumentId.get(alert.id), ...alert })
  })
  return dedupeAlerts(sortThreatRecords([...byDocumentId.values()]))
}

const REPORT_DATE_FIELDS = ['detectionDate', 'detectedAt', 'createdAt', 'updatedAt']
function reportRecordDate(record) { for (const field of REPORT_DATE_FIELDS) { const date = asDate(record[field]); if (date) return date } return null }
function reportCsvCell(value) { const text = value == null ? '' : String(value); return `"${text.replaceAll('"', '""')}"` }

function getFirestoreDistribution(records, aggregateCounts = null) {
  const counts = aggregateCounts || records.reduce((result, record) => { const name = record.category || 'Other'; result[name] = (result[name] || 0) + 1; return result }, {})
  const total = aggregateCounts ? Object.values(aggregateCounts).reduce((sum, count) => sum + count, 0) || 1 : records.length || 1
  const known = categories.filter((category) => counts[category.name]).map((category) => ({ name: category.name, value: Math.round((counts[category.name] / total) * 100), color: category.tone === 'cyan' ? '#43d9ff' : category.tone === 'violet' ? '#8b7cff' : category.tone === 'amber' ? '#f6b75d' : category.tone === 'red' ? '#ef6b82' : category.tone === 'pink' ? '#ef82b7' : '#6e86a0' }))
  const otherCount = Object.entries(counts).filter(([name]) => !categories.some((category) => category.name === name)).reduce((sum, [, count]) => sum + count, 0)
  if (otherCount) known.push({ name: 'Other', value: Math.round((otherCount / total) * 100), color: '#4d6585' })
  return known
}

function FirestoreNotice({ kind, message }) { return <div className={`firestore-notice ${kind}`}><Database size={16} /><span><b>{kind === 'live' ? 'Live Firestore data' : kind === 'loading' ? 'Loading Firestore data' : kind === 'empty' ? 'Firestore collection is empty' : 'Firestore read error'}</b> {message}</span></div> }

function buildDashboardSnapshot({ rows, records, demo }) {
  const currentRows = rows.slice(0, 10)
  const total = demo ? 1649 : records.length
  const categoryCounts = (demo ? categories.map((category) => ({ name: category.name, value: category.count })) : categories.map((category) => ({ name: category.name, value: records.filter((record) => record.category === category.name).length }))).filter((item) => item.value > 0)
  const maxCategory = Math.max(...categoryCounts.map((item) => item.value), 1)
  const width = 1440
  const height = 1060 + currentRows.length * 38
  const canvas = document.createElement('canvas')
  canvas.width = width * 2
  canvas.height = height * 2
  const context = canvas.getContext('2d')
  context.scale(2, 2)
  context.fillStyle = '#0b1320'
  context.fillRect(0, 0, width, height)
  context.fillStyle = '#e8f1fc'
  context.font = '700 30px Arial'
  context.fillText('CYBERGUARD', 48, 54)
  context.fillStyle = '#8ea4bd'
  context.font = '16px Arial'
  context.fillText(demo ? 'Dashboard snapshot · demonstration workspace' : 'Dashboard snapshot · authenticated Firestore data', 48, 84)
  context.fillStyle = '#43d9ff'
  context.fillRect(48, 106, 1344, 2)

  const statValues = demo ? [['Total threats detected', '1,649'], ['Malware detected', '524'], ['Phishing detected', '387'], ['Ransomware detected', '96'], ['Emerging threats', '23']] : [['Total threats detected', String(total)], ['Malware detected', String(categoryCounts.find((item) => item.name === 'Malware')?.value || 0)], ['Phishing detected', String(categoryCounts.find((item) => item.name === 'Phishing')?.value || 0)], ['Ransomware detected', String(categoryCounts.find((item) => item.name === 'Ransomware')?.value || 0)], ['Emerging threats', String(records.filter((record) => record.isEmerging).length)]]
  statValues.forEach(([label, value], index) => {
    const x = 48 + index * 267
    context.fillStyle = '#101d30'
    context.fillRect(x, 136, 244, 104)
    context.fillStyle = '#8ea4bd'
    context.font = '14px Arial'
    context.fillText(label, x + 18, 164)
    context.fillStyle = '#f4f8ff'
    context.font = '700 28px Arial'
    context.fillText(value, x + 18, 207)
  })

  context.fillStyle = '#101d30'
  context.fillRect(48, 270, 810, 300)
  context.fillRect(882, 270, 510, 300)
  context.fillStyle = '#f4f8ff'
  context.font = '700 19px Arial'
  context.fillText('Threat activity', 72, 308)
  context.fillText('Threat distribution', 906, 308)
  context.fillStyle = '#8ea4bd'
  context.font = '14px Arial'
  context.fillText(demo ? 'Detected vs blocked over the last 7 days' : 'Records currently in Firestore', 72, 334)
  context.fillText('Current category share', 906, 334)
  const chartData = demo ? activity : [{ day: 'Firestore', detected: records.length, blocked: records.filter((record) => ['contained', 'resolved'].includes(record.status.toLowerCase())).length }]
  const chartMax = Math.max(...chartData.flatMap((item) => [item.detected, item.blocked]), 1)
  const chartX = 80
  const chartY = 520
  const chartWidth = 740
  const chartHeight = 150
  context.strokeStyle = '#28405d'
  context.lineWidth = 1
  for (let index = 0; index < 4; index += 1) {
    const y = chartY - (index * chartHeight) / 3
    context.beginPath()
    context.moveTo(chartX, y)
    context.lineTo(chartX + chartWidth, y)
    context.stroke()
  }
  const points = chartData.map((item, index) => ({ x: chartX + (chartData.length === 1 ? chartWidth / 2 : (index * chartWidth) / (chartData.length - 1)), detected: chartY - (item.detected / chartMax) * chartHeight, blocked: chartY - (item.blocked / chartMax) * chartHeight }))
  ;[['detected', '#43d9ff'], ['blocked', '#8b7cff']].forEach(([key, color]) => {
    context.strokeStyle = color
    context.lineWidth = 3
    context.beginPath()
    points.forEach((point, index) => index ? context.lineTo(point.x, point[key]) : context.moveTo(point.x, point[key]))
    context.stroke()
  })
  context.font = '12px Arial'
  context.fillStyle = '#8ea4bd'
  chartData.forEach((item, index) => context.fillText(item.day, points[index].x - 24, 548))
  categoryCounts.slice(0, 6).forEach((item, index) => {
    const y = 374 + index * 30
    context.fillStyle = '#8ea4bd'
    context.font = '13px Arial'
    context.fillText(item.name, 906, y)
    context.fillStyle = '#43d9ff'
    context.fillRect(1010, y - 12, (item.value / maxCategory) * 280, 14)
    context.fillStyle = '#f4f8ff'
    context.fillText(String(item.value), 1308, y)
  })

  context.fillStyle = '#f4f8ff'
  context.font = '700 21px Arial'
  context.fillText('Visible threat information', 48, 620)
  context.fillStyle = '#8ea4bd'
  context.font = '14px Arial'
  context.fillText(`${currentRows.length} row${currentRows.length === 1 ? '' : 's'} shown from the current dashboard filter`, 48, 646)
  const columns = [['ID', 48], ['Threat', 190], ['Category', 610], ['Severity', 800], ['Source', 970], ['Status', 1190]]
  context.fillStyle = '#28405d'
  context.fillRect(48, 670, 1344, 34)
  context.fillStyle = '#b9c9dc'
  context.font = '700 12px Arial'
  columns.forEach(([label, x]) => context.fillText(label, x, 692))
  currentRows.forEach((row, index) => {
    const y = 734 + index * 38
    context.fillStyle = index % 2 ? '#0f1a2a' : '#101d30'
    context.fillRect(48, y - 22, 1344, 38)
    context.fillStyle = '#dce8f5'
    context.font = '13px Arial'
    context.fillText(String(row.id || '—').slice(0, 18), 48, y)
    context.fillText(String(row.name || '—').slice(0, 38), 190, y)
    context.fillText(String(row.category || '—').slice(0, 20), 610, y)
    context.fillText(String(row.severity || '—').slice(0, 12), 800, y)
    context.fillText(String(row.source || '—').slice(0, 20), 970, y)
    context.fillText(String(row.status || '—').slice(0, 16), 1190, y)
  })
  return canvas
}

function SnapshotExportButton({ rows, records = [], demo = records.some((record) => record.isDemo) }) {
  const [status, setStatus] = useState({ kind: '', message: '' })
  const navigate = useNavigate()
  const location = useLocation()
  const selectToday = () => {
    const params = new URLSearchParams(location.search)
    params.set('date', todayInputValue())
    navigate(`${location.pathname}?${params.toString()}`)
  }
  const exportSnapshot = () => {
    try {
      const canvas = buildDashboardSnapshot({ rows, records, demo })
      canvas.toBlob((blob) => {
        if (!blob) {
          setStatus({ kind: 'error', message: 'Export failed: the browser could not create a PNG image.' })
          return
        }
        const link = document.createElement('a')
        const objectUrl = URL.createObjectURL(blob)
        link.href = objectUrl
        link.download = `cyberguard-dashboard-${new Date().toISOString().slice(0, 10)}.png`
        document.body.appendChild(link)
        link.click()
        link.remove()
        window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000)
        setStatus({ kind: 'success', message: 'Snapshot downloaded.' })
      }, 'image/png')
    } catch (snapshotError) {
      setStatus({ kind: 'error', message: `Export failed: ${snapshotError.message}` })
    }
  }
  return <div className="snapshot-export"><button className="text-action" type="button" onClick={selectToday}>Today</button><button className="outline-btn" type="button" onClick={exportSnapshot}><Download size={16} /> Export snapshot</button>{status.message && <span className={`snapshot-status ${status.kind}`} role="status" aria-live="polite">{status.message}</span>}</div>
}

function Dashboard({ query }) {
  const { records, loading, error, isDemo } = useThreatDataSource()
  const { data: categoryCounts, loading: countsLoading, error: countsError } = useCategoryCounts()
  const dashboardMetrics = { total: isDemo ? null : (countsLoading || (countsError && !categoryCounts) ? '—' : categoryCounts?.live_threat_total ?? records.length) }
  if (loading) return <><PageIntro eyebrow="Operational overview" title="Dashboard overview">Connecting to the authenticated Firestore workspace.</PageIntro><FirestoreNotice kind="loading" message="Waiting for the threats collection snapshot..." /></>
  if (error) return <DashboardMetricsContext.Provider value={dashboardMetrics}><FirestoreNotice kind="error" message={error} /><LiveDashboard query={query} records={records} isDemo={false} categoryCounts={categoryCounts} countsLoading={countsLoading} countsError={countsError} /></DashboardMetricsContext.Provider>
  return <DashboardMetricsContext.Provider value={dashboardMetrics}>{isDemo && <DemoDataNotice />}<LiveDashboard query={query} records={records} isDemo={isDemo} categoryCounts={categoryCounts} countsLoading={countsLoading} countsError={countsError} /></DashboardMetricsContext.Provider>
}

function DemoDataNotice() { return <div className="demo-banner warning"><Sparkles size={16} /><span><b>DEMO DATA</b> Firestore is empty. These local demonstration records are not written to Firebase.</span></div> }

function buildThreatActivity(records, isDemo = false) {
  const grouped = records.reduce((result, record) => {
    const date = isDemo ? asDate(record.demoDate) : asDate(record.detectionDate || record.detectedAt || record.createdAt || record.updatedAt)
    if (!date) return result
    const day = `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`
    if (!result[day]) result[day] = { day, detected: 0, blocked: 0 }
    result[day].detected += 1
    if (['contained', 'resolved'].includes(String(record.status || '').toLowerCase())) result[day].blocked += 1
    return result
  }, {})
  const activity = Object.values(grouped).sort((left, right) => left.day.localeCompare(right.day))
  return activity.length ? activity : [{ day: isDemo ? 'Demo data' : 'No dated records', detected: records.length, blocked: 0 }]
}

function LiveDashboard({ query, records, isDemo = false, categoryCounts = null, countsLoading = false, countsError = '' }) {
  const [cat, setCat] = useState('All categories')
  const [severity, setSeverity] = useState('All severities')
  const [selected, setSelected] = useState(null)
  const countsUnavailable = Boolean(countsError) && !categoryCounts
  const distributionData = getFirestoreDistribution(records, categoryCounts?.live_threats || null)
  const filtered = records.filter((record) => (!query || Object.values(record).join(' ').toLowerCase().includes(query.toLowerCase())) && (cat === 'All categories' || record.category === cat) && (severity === 'All severities' || record.severity === severity))
  const trainingCount = (name) => countsLoading || countsUnavailable ? '—' : String(categoryCounts?.approved_training?.[name] ?? 0)
  const chartData = buildThreatActivity(records, isDemo)
  const displayedCount = (name) => countsLoading || countsUnavailable ? '—' : String(categoryCounts?.live_threats?.[name] ?? 0)
  return <><PageIntro eyebrow="Operational overview" title="Dashboard overview" action={<div className="dashboard-actions"><SnapshotExportButton rows={filtered} records={records} /><span className="live-chip"><span />Realtime sync active</span></div>}>Monitor authenticated Firestore threat records and response posture across your CyberGuard workspace.</PageIntro><FirestoreNotice kind="live" message={`${records.length} threat record${records.length === 1 ? '' : 's'} loaded from the threats collection. Approved training samples are tracked separately.`} />{countsError && <FirestoreNotice kind="error" message={countsError} />}<div className="stats-grid dashboard-primary-metrics"><StatCard icon={ShieldAlert} label="Total threats detected" value={records.length} change="Live" caption="Firestore total" tone="cyan" /><StatCard icon={Shield} label="Malware detected" value={displayedCount('Malware')} change="Live" caption="Firestore count" tone="violet" /><StatCard icon={Globe2} label="Phishing detected" value={displayedCount('Phishing')} change="Live" caption="Firestore count" tone="amber" /><StatCard icon={Zap} label="Ransomware detected" value={displayedCount('Ransomware')} change="Live" caption="Firestore count" tone="red" /></div><div className="stats-grid category-counts"><StatCard icon={Bot} label="Botnets observed" value={displayedCount('Botnets')} change="Live" caption="Firestore count" tone="amber" /><StatCard icon={FileText} label="Spam training samples" value={isDemo ? '—' : trainingCount('Spam')} change="Approved" caption="Training dataset" tone="slate" /></div><div className="grid-two analytics"><ChartCard title="Threat activity" subtitle="Records currently in Firestore" legend><ResponsiveContainer width="100%" height={260}><BarChart data={chartData}><CartesianGrid stroke="#1d3048" vertical={false} /><XAxis dataKey="day" tick={{ fill: '#7589a3', fontSize: 11 }} axisLine={false} tickLine={false} /><YAxis tick={{ fill: '#7589a3', fontSize: 11 }} axisLine={false} tickLine={false} /><Tooltip contentStyle={{ background: '#101d30', border: '1px solid #28405d', borderRadius: 10 }} /><Bar dataKey="detected" fill="#43d9ff" radius={[5, 5, 0, 0]} /><Bar dataKey="blocked" fill="#8b7cff" radius={[5, 5, 0, 0]} /></BarChart></ResponsiveContainer></ChartCard><ChartCard title="Threat distribution" subtitle="Category share from Firestore"><div className="donut-wrap"><ResponsiveContainer width="52%" height={220}><PieChart><Pie data={distributionData} innerRadius={66} outerRadius={90} paddingAngle={3} dataKey="value" stroke="none">{distributionData.map((item) => <Cell key={item.name} fill={item.color} />)}</Pie><Tooltip contentStyle={{ background: '#101d30', border: '1px solid #28405d', borderRadius: 10 }} /></PieChart></ResponsiveContainer><div className="donut-center"><b>{records.length}</b><span>records</span></div><div className="legend-list">{distributionData.map((item) => <div key={item.name}><i style={{ background: item.color }} />{item.name}<b>{item.value}%</b></div>)}</div></div></ChartCard></div><div className="section-head"><div><h3>Recent threat detections</h3><p>Realtime records from the authenticated threats collection.</p></div><NavLink className="text-link" to="/monitoring">View live feed <ChevronRight size={15} /></NavLink></div><div className="filters"><div className="table-search"><Search size={16} /><input value={query} readOnly placeholder="Search threats..." /></div><select value={cat} onChange={(event) => setCat(event.target.value)}><option>All categories</option>{categories.map((category) => <option key={category.name}>{category.name}</option>)}</select><select value={severity} onChange={(event) => setSeverity(event.target.value)}><option>All severities</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select><button className="filter-btn"><Filter size={15} /> Filters</button></div><ThreatTable rows={filtered} onSelect={setSelected} />{selected && <ThreatModal threat={selected} close={() => setSelected(null)} isFirestoreRecord />}</>
}

function SampleDashboard({ query }) {
  const [cat, setCat] = useState('All categories'); const [severity, setSeverity] = useState('All severities'); const [selected, setSelected] = useState(null); const filtered = sampleThreats.filter(t => (!query || Object.values(t).join(' ').toLowerCase().includes(query.toLowerCase())) && (cat === 'All categories' || t.category === cat) && (severity === 'All severities' || t.severity === severity))
  return <><PageIntro eyebrow="Operational overview" title="Dashboard overview" action={<SnapshotExportButton rows={filtered} demo />}>Monitor activity, classifications, and response posture across your threat intelligence workspace.</PageIntro><div className="demo-banner"><Sparkles size={16} /><span><b>Demonstration workspace</b> All metrics and records shown here are realistic sample data for your IEEE project presentation.</span></div><div className="stats-grid"><StatCard icon={ShieldAlert} label="Total threats detected" value="1,649" change="+12.8%" tone="cyan" /><StatCard icon={Shield} label="Malware detected" value="524" change="+8.4%" tone="violet" /><StatCard icon={Globe2} label="Phishing detected" value="387" change="+16.2%" tone="amber" /><StatCard icon={Zap} label="Ransomware detected" value="96" change="-4.6%" tone="red" /><StatCard icon={Sparkles} label="Emerging threats" value="23" change="+22.1%" tone="pink" /></div><div className="grid-two analytics"><ChartCard title="Threat activity" subtitle="Detected vs blocked over the last 7 days" legend><ResponsiveContainer width="100%" height={260}><AreaChart data={activity}><defs><linearGradient id="detected" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#43d9ff" stopOpacity=".25" /><stop offset="100%" stopColor="#43d9ff" stopOpacity="0" /></linearGradient></defs><CartesianGrid stroke="#1d3048" vertical={false} /><XAxis dataKey="day" tick={{ fill: '#7589a3', fontSize: 11 }} axisLine={false} tickLine={false} /><YAxis tick={{ fill: '#7589a3', fontSize: 11 }} axisLine={false} tickLine={false} /><Tooltip contentStyle={{ background: '#101d30', border: '1px solid #28405d', borderRadius: 10, color: '#e8f1fc' }} /><Area type="monotone" dataKey="detected" stroke="#43d9ff" strokeWidth={2.5} fill="url(#detected)" /><Area type="monotone" dataKey="blocked" stroke="#8b7cff" strokeWidth={2} fill="none" /></AreaChart></ResponsiveContainer></ChartCard><ChartCard title="Threat distribution" subtitle="Share of classified detections"><div className="donut-wrap"><ResponsiveContainer width="52%" height={220}><PieChart><Pie data={distribution} innerRadius={66} outerRadius={90} paddingAngle={3} dataKey="value" stroke="none">{distribution.map(d => <Cell key={d.name} fill={d.color} />)}</Pie><Tooltip contentStyle={{ background: '#101d30', border: '1px solid #28405d', borderRadius: 10 }} /></PieChart></ResponsiveContainer><div className="donut-center"><b>1,649</b><span>total</span></div><div className="legend-list">{distribution.map(d => <div key={d.name}><i style={{ background: d.color }} />{d.name}<b>{d.value}%</b></div>)}</div></div></ChartCard></div><div className="section-head"><div><h3>Recent threat detections</h3><p>Latest classified activity from connected demonstration sources.</p></div><NavLink className="text-link" to="/monitoring">View live feed <ChevronRight size={15} /></NavLink></div><div className="filters"><div className="table-search"><Search size={16} /><input value={query} readOnly placeholder="Search threats..." /></div><select value={cat} onChange={e => setCat(e.target.value)}><option>All categories</option>{categories.map(c => <option key={c.name}>{c.name}</option>)}</select><select value={severity} onChange={e => setSeverity(e.target.value)}><option>All severities</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select><button className="filter-btn"><Filter size={15} /> Filters</button></div><ThreatTable rows={filtered} onSelect={setSelected} />{selected && <ThreatModal threat={selected} close={() => setSelected(null)} />}</>
}
function ThreatTable({ rows, onSelect }) { return <div className="panel table-panel"><div className="table-wrap"><table><thead><tr><th>Threat ID</th><th>Threat name</th><th>Category</th><th>Source</th><th>Severity</th><th>Detection date</th><th>Status</th><th /></tr></thead><tbody>{rows.length ? rows.map(t => <tr key={t.id}><td className="mono">{t.id}</td><td><b>{t.name}</b></td><td><span className="category-label">{t.category}</span></td><td>{t.source}</td><td><Severity value={t.severity} /></td><td className="muted">{t.date}</td><td><span className={`status ${t.status.toLowerCase()}`}>{t.status}</span></td><td><button className="view-btn" onClick={() => onSelect(t)}>View <ChevronRight size={14} /></button></td></tr>) : <tr><td colSpan="8" className="empty">No threats match your filters.</td></tr>}</tbody></table></div></div> }
function ThreatModal({ threat, close, isFirestoreRecord = false }) {
  const navigate = useNavigate()

  return <div className="modal-backdrop" onClick={close}><div className="modal" onClick={(event) => event.stopPropagation()}><button className="modal-close" onClick={close}><X size={18} /></button><div className="modal-icon"><ShieldAlert size={22} /></div><div className="eyebrow">{isFirestoreRecord ? 'FIRESTORE RECORD' : 'SAMPLE RECORD'} / {threat.id}</div><h2>{threat.name}</h2><p>{threat.summary}</p><div className="detail-grid"><span>Category <b>{threat.category}</b></span><span>Severity <b><Severity value={threat.severity} /></b></span><span>Source <b>{threat.source}</b></span><span>Status <b>{threat.status}</b></span></div>{isFirestoreRecord && <div className="modal-update"><label>Current status<select value={threat.status} disabled aria-label="Current status"><option>{threat.status}</option></select></label><small>Threat updates are managed by the trusted Flask backend.</small></div>}<button className="primary-btn" onClick={() => { close(); navigate(`/threat/${threat.id}`) }}>Open full details <ChevronRight size={16} /></button></div></div>
}
function Monitoring() {
  const [monitoringQuery, setMonitoringQuery] = useState('')
  const [category, setCategory] = useState('All categories')
  const [monitoringDate, setMonitoringDate] = useState('')
  const { records, loading, error, isDemo } = useThreatDataSource()
  const [categoryRecordsByName, setCategoryRecordsByName] = useState({})
  const [categoryLoading, setCategoryLoading] = useState(false)
  const [categoryError, setCategoryError] = useState('')

  useEffect(() => {
    if (isDemo) {
      setCategoryRecordsByName({})
      setCategoryLoading(false)
      setCategoryError('')
      return undefined
    }
    const requestedCategories = category === 'All categories' ? firestoreMonitoringCategories : [category]
    const missingCategories = requestedCategories.filter((name) => !Object.hasOwn(categoryRecordsByName, name))
    if (!missingCategories.length) {
      setCategoryLoading(false)
      setCategoryError('')
      return undefined
    }
    let active = true
    setCategoryLoading(true)
    setCategoryError('')
    Promise.all(missingCategories.map((name) => getThreatRecordsByCategory(name)))
      .then((loadedRecords) => {
        if (!active) return
        setCategoryRecordsByName((current) => ({
          ...current,
          ...Object.fromEntries(missingCategories.map((name, index) => [name, loadedRecords[index]])),
        }))
      })
      .catch((requestError) => { if (active) setCategoryError(requestError.message || 'Unable to load this category.') })
      .finally(() => { if (active) setCategoryLoading(false) })
    return () => { active = false }
  }, [category, isDemo, categoryRecordsByName])

  if (loading) return <><PageIntro eyebrow="Continuous collection" title="Live threat monitoring">Connecting to the authenticated Firestore workspace.</PageIntro><FirestoreNotice kind="loading" message="Waiting for the threats collection snapshot..." /></>
  if (error) return <><PageIntro eyebrow="Continuous collection" title="Live threat monitoring">Unable to read the authenticated Firestore threats collection.</PageIntro><FirestoreNotice kind="error" message={error} /></>
  const monitoringRecords = selectMonitoringRecords({ realtimeRecords: records, category, categoryRecordsByName, allCategories: firestoreMonitoringCategories })
  const availableDates = [...new Set(monitoringRecords.map((record) => isDemo ? record.demoDate : threatDateKey(record, ['detectionDate', 'detectedAt', 'createdAt', 'updatedAt'])).filter(Boolean))].sort().reverse()
  const filtered = filterThreatDataset(monitoringRecords, monitoringDate, isDemo)
  const visibleCount = filterThreatRecords(filtered, { query: monitoringQuery, category }).length
  return <>{isDemo && <DemoDataNotice />}<PageIntro eyebrow="Continuous collection" title="Live threat monitoring" action={isDemo ? <span className="sample-label">DEMO DATA</span> : <span className="live-chip"><span />Realtime sync active</span>}>{isDemo ? 'Local demonstration records are shown because Firestore is empty.' : 'Realtime records from the authenticated Firestore threats collection.'}</PageIntro>{categoryError && <FirestoreNotice kind="error" message={categoryError} />}{categoryLoading && <FirestoreNotice kind="loading" message={`Loading the latest ${category} records...`} />}<FirestoreNotice kind={isDemo ? 'empty' : 'live'} message={isDemo ? `${visibleCount} demonstration threat record${visibleCount === 1 ? '' : 's'} match the monitoring filter (${records.length} loaded before date filtering).` : `${visibleCount} threat record${visibleCount === 1 ? '' : 's'} match the monitoring filter (${monitoringRecords.length} loaded before date filtering).`} /><MonitoringFeed query={monitoringQuery} setQuery={setMonitoringQuery} category={category} setCategory={setCategory} monitoringDate={monitoringDate} setMonitoringDate={setMonitoringDate} availableDates={availableDates} rows={filtered} demo={isDemo} /></>
}

function MonitoringFeed({ query, setQuery, category, setCategory, monitoringDate, setMonitoringDate, availableDates, rows, demo = false }) {
  const navigate = useNavigate()
  const visible = filterThreatRecords(rows, { query, category })
  const openThreat = (threat) => navigate(threatDetailPath(threat))
  const handleCardKeyDown = (event, threat) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); openThreat(threat) } }
  return <><div className="filters"><div className="table-search"><Search size={16} /><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search live feed..." aria-label="Search live feed" /></div><select value={monitoringDate} onChange={(event) => setMonitoringDate(event.target.value)} aria-label="Monitoring date filter"><option value="">All dates</option>{availableDates.map((date) => <option key={date} value={date}>{formatHeaderDate(date)}</option>)}</select><select value={category} onChange={(event) => setCategory(event.target.value)} aria-label="Monitoring category filter"><option>All categories</option>{monitoringFilterCategories.map((item) => <option key={item.name}>{item.name}</option>)}</select></div><div className="feed-list">{visible.length ? visible.map((threat) => <div className="feed-item" key={threat.id} role="link" tabIndex="0" onClick={() => openThreat(threat)} onKeyDown={(event) => handleCardKeyDown(event, threat)}><div className="feed-main"><div className="feed-top"><span className="mono">{threat.id}</span><span className="feed-time">{threat.date || 'Timestamp pending'}</span></div><h3>{threat.name || threat.id || 'Unnamed threat'}</h3><p className={threat.malwareUrlDisplay ? 'feed-url' : ''} title={threat.malwareUrl || undefined}>{threat.malwareUrlDisplay || threat.summary || 'No description provided.'}</p><div className="feed-meta"><span><Database size={13} /> {threat.source || 'Firestore'}</span><span><Shield size={13} /> {threat.category || 'Unclassified'}</span><span className={`status ${(threat.status || 'New').toLowerCase()}`}>{threat.status || 'New'}</span>{demo && <span className="sample-label">Sample</span>}</div></div><button className="feed-open" type="button" aria-label={`Open details for ${threat.name || threat.id || 'threat'}`} onClick={(event) => { event.stopPropagation(); openThreat(threat) }}><ChevronRight size={18} /></button></div>) : <div className="panel empty">{category === 'Spam' ? 'No live Spam records are available. Spam training samples are available for classification and are not shown as live threats.' : 'No monitoring records match the current filter.'}</div>}</div></>
}
function Classification() {
  const [text, setText] = useState('')
  const [mode, setMode] = useState('auto')
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [categoryModels, setCategoryModels] = useState(null)
  const analysisRequest = useRef(0)

  useEffect(() => {
    getBackendHealth().then((health) => setCategoryModels(health.category_models || {})).catch(() => setCategoryModels({}))
  }, [])

  const displayedCategories = classificationCategories.map((category) => {
    const modelStatus = categoryModels?.[category.name]
    const status = modelStatus?.status
    if (!status) return { ...category, status: 'Checking backend health', statusNote: 'Verifying model availability.' }
    if (status === 'available' && modelStatus.type === 'network') {
      return { ...category, status: 'Trained', statusNote: `Random Forest artifact available; macro F1 ${Number(modelStatus.metrics?.f1_macro || 0).toFixed(3)}.`, scope: 'Network model' }
    }
    if (status === 'available' && modelStatus.type === 'behavioral') {
      return { ...category, status: 'Trained', statusNote: `Logistic Regression artifact available; test accuracy ${Number(modelStatus.metrics?.accuracy || 0).toFixed(4)} · F1-score ${Number(modelStatus.metrics?.f1 || 0).toFixed(4)}.`, scope: 'Behavioral model' }
    }
    if (status === 'available') return { ...category, status: 'Trained', statusNote: `${category.model} artifact available.` }
    return { ...category, status: 'Health check required', statusNote: 'Backend health did not report an available artifact.' }
  })

  const submit = async (event) => {
    event.preventDefault()
    setError('')
    setResult(null)
    setBusy(true)
    const requestId = ++analysisRequest.current
    try {
      const analysis = await classifyExperimentalMode(text, mode)
      if (requestId === analysisRequest.current) setResult(analysis)
    } catch (classificationError) {
      if (requestId === analysisRequest.current) setError(classificationError.message)
    } finally {
      if (requestId === analysisRequest.current) setBusy(false)
    }
  }

  const clearAnalysis = () => {
    analysisRequest.current += 1
    setText('')
    setResult(null)
    setError('')
    setBusy(false)
  }

  return <>
    <PageIntro eyebrow="CyberGuard Intelligence" title="CyberGuard Intelligence">AI-Powered Threat Analysis</PageIntro>
    <div className="experimental-notice"><ShieldAlert size={17} /><span>Five-category ML coverage: Malware, Phishing, Spam, Botnets and Ransomware are supported. Availability is reported by the backend health endpoint.</span></div>
    <div className="intelligence-layout">
      <div className="panel classification-console intelligence-console">
        <div className="panel-head"><div><div className="intel-kicker"><Zap size={14} /> THREAT ANALYZER</div><h3>Analyze a suspicious message</h3><p>{mode === 'malware' ? 'Screen a threat description with the Malware-vs-background detector.' : mode === 'phishing-spam' ? 'Paste an email or SMS for Phishing-versus-Spam analysis.' : 'Auto mode checks the Malware Detector first, then uses Phishing/Spam when appropriate.'}</p></div><Shield size={21} /></div>
        <div className="filter-pills" role="group" aria-label="Model selection"><button type="button" className={mode === 'auto' ? 'active' : ''} onClick={() => { setMode('auto'); setResult(null); setError('') }}>Auto / safe</button><button type="button" className={mode === 'phishing-spam' ? 'active' : ''} onClick={() => { setMode('phishing-spam'); setResult(null); setError('') }}>Phishing / Spam</button><button type="button" className={mode === 'malware' ? 'active' : ''} onClick={() => { setMode('malware'); setResult(null); setError('') }}>Malware detector</button></div>
        {error && <div className="firestore-notice error"><AlertTriangle size={16} /><span><b>Analysis failed</b> {error}</span></div>}
        {result && <div className={`intel-result ${result.category.toLowerCase().replaceAll('/', '-')}`}><div className="result-mark"><CheckCircle2 size={21} /></div><div><span className="result-label">CLASSIFICATION RESULT</span><h3>{result.category}</h3><p>{result.category === 'Unknown/Abstain' ? 'The selected model could not make a sufficiently supported classification. Treat this as Unknown, not as a benign verdict.' : result.category === 'Malware' ? 'This text resembles the approved Malware profiles used by the Malware Detector.' : result.category === 'Phishing' ? 'This message resembles credential-harvesting or social-engineering content seen in the Phishing dataset.' : 'This message resembles unsolicited promotional or bulk-message content seen in the Spam dataset.'}</p><small className="result-model">Model: {result.model_name}{result.routing ? ` · Routing: ${result.routing}` : ''}</small></div></div>}
        <form onSubmit={submit} className="classification-form">
          <label htmlFor="intel-message">Message content<textarea id="intel-message" value={text} onChange={(event) => setText(event.target.value)} placeholder="Paste a suspicious email or message here..." rows="9" maxLength="10000" required /></label>
          <div className="intel-form-foot"><span>{text.length.toLocaleString()} / 10,000 characters</span><div className="intel-actions"><button className="secondary-btn intel-clear" type="button" onClick={clearAnalysis} disabled={busy && !text}><RotateCcw size={15} />Clear</button><button className="primary-btn intel-submit" type="submit" disabled={busy}>{busy ? <><span className="loading-dot" />Analyzing...</> : <><Zap size={16} />Analyze threat</>}</button></div></div>
        </form>
        <div className="example-strip"><span>Try an example</span><button type="button" onClick={() => setText('Your account has been suspended. Verify your password immediately using the secure link below.')}>Account verification</button><button type="button" onClick={() => setText('Congratulations! You have won a limited-time reward. Reply YES to claim your prize today.')}>Prize notification</button></div>
      </div>
      <aside className="panel intel-sidebar"><div className="intel-side-icon"><Shield size={19} /></div><span className="result-label">MODEL PROFILE</span><h3>{mode === 'auto' ? 'Safe routed analysis' : 'TF-IDF + LinearSVC'}</h3><p>{mode === 'malware' ? 'Malware Detector trained on approved Malware profiles.' : mode === 'phishing-spam' ? 'TF-IDF + LinearSVC trained for Phishing and Spam classification.' : 'Auto mode invokes the Malware Detector first and falls back to Phishing/Spam when appropriate.'}</p><div className="support-list"><span><i className={mode !== 'malware' ? 'supported' : 'unsupported'} />Phishing {mode === 'malware' && <em>not selected</em>}</span><span><i className={mode !== 'malware' ? 'supported' : 'unsupported'} />Spam {mode === 'malware' && <em>not selected</em>}</span><span><i className={mode !== 'phishing-spam' ? 'supported' : 'unsupported'} />Malware {mode === 'phishing-spam' && <em>not selected</em>}</span><span><i className="supported" />Ransomware <em>Logistic Regression behavioral model</em></span></div><div className="intel-disclaimer"><AlertTriangle size={15} /><span>Results are research signals, not guaranteed security verdicts. No calibrated confidence is displayed.</span></div></aside>
    </div>
    <div className="section-head"><div><h3>Six-category model coverage</h3><p>Current model availability and evaluation details from the authenticated backend health endpoint.</p></div></div>
    <div className="category-grid">{displayedCategories.map(c => { const Icon = c.icon; return <div className="category-card" key={c.name}><div className={`category-icon ${c.tone}`}><Icon size={21} /></div><div className="category-card-head"><h3>{c.name}</h3><span>{c.scope}</span></div><p>{c.description}</p><div className="category-foot"><span>Model</span><b>{c.model}</b><span>Status</span><b className={`taxonomy-status ${c.status === 'Trained' ? 'available' : 'untrained'}`}>{c.status}</b><small>{c.statusNote}</small></div></div> })}</div>
  </>
}
function buildEmergingEvidence(records) {
  const dated = records.map((record) => ({ record, date: asDate(record.detectionDate || record.detectedAt || record.createdAt || record.updatedAt) })).filter((item) => item.date)
  const byDay = dated.reduce((result, item) => {
    const day = `${item.date.getFullYear()}-${String(item.date.getMonth() + 1).padStart(2, '0')}-${String(item.date.getDate()).padStart(2, '0')}`
    result[day] = (result[day] || 0) + 1
    return result
  }, {})
  const activity = Object.entries(byDay).sort(([left], [right]) => left.localeCompare(right)).map(([day, count]) => ({ day, detected: count }))
  const latest = activity.at(-1)
  const baseline = activity.slice(-8, -1).map((item) => item.detected)
  const baselineAverage = baseline.length ? baseline.reduce((sum, value) => sum + value, 0) / baseline.length : 0
  const unusualIncrease = latest && baseline.length >= 2 && baselineAverage > 0 && latest.detected > baselineAverage * 1.5 ? { latest, baselineAverage: Math.round(baselineAverage * 10) / 10 } : null
  const newest = dated.sort((left, right) => right.date - left.date).slice(0, 5)
  return { activity, unusualIncrease, newest }
}

// Legacy implementation retained for reference while the verified analytics page is active.
function EmergingLegacy() {
  const { records, loading, error } = useRealtimeThreats()
  if (loading) return <><PageIntro eyebrow="Early warning system" title="Emerging threats">Waiting for authenticated Firestore records.</PageIntro><FirestoreNotice kind="loading" message="Checking the threats collection for trend evidence..." /></>
  if (!records.length) return <EmptyEmerging error={error} />
  const normalized = records.map(normalizeThreatRecord)
  const counts = Object.entries(normalized.reduce((result, record) => { const category = record.category || 'Unclassified'; result[category] = (result[category] || 0) + 1; return result }, {})).sort((a, b) => b[1] - a[1])
  const evidence = buildEmergingEvidence(records)
  if (evidence)
  return <><PageIntro eyebrow="Early warning system" title="Emerging threats"><span className="sample-label">OBSERVATIONAL TREND SIGNALS</span> These views summarize authenticated Firestore records only. They are not confirmed attacks, predictions, attribution or severity assessments.</PageIntro><FirestoreNotice kind="live" message={`Trend summary uses ${normalized.length} authenticated Firestore threat records.`} /><div className="grid-two analytics"><ChartCard title="Category distribution" subtitle="Observed counts in Firestore"><ResponsiveContainer width="100%" height={260}><BarChart layout="vertical" data={counts.map(([name, value]) => ({ name, value }))}><CartesianGrid stroke="#1d3048" horizontal={false} /><XAxis type="number" allowDecimals={false} tick={{ fill: '#7589a3', fontSize: 11 }} axisLine={false} /><YAxis dataKey="name" type="category" tick={{ fill: '#aabbd0', fontSize: 11 }} width={110} axisLine={false} /><Bar dataKey="value" fill="#8b7cff" radius={[0, 5, 5, 0]} /></BarChart></ResponsiveContainer></ChartCard><ChartCard title="Threat activity over time" subtitle="Records grouped by their stored timestamp"><ResponsiveContainer width="100%" height={260}><BarChart data={evidence.activity}><CartesianGrid stroke="#1d3048" vertical={false} /><XAxis dataKey="day" tick={{ fill: '#7589a3', fontSize: 10 }} axisLine={false} tickLine={false} /><YAxis allowDecimals={false} tick={{ fill: '#7589a3', fontSize: 11 }} axisLine={false} tickLine={false} /><Tooltip contentStyle={{ background: '#101d30', border: '1px solid #28405d', borderRadius: 10 }} /><Bar dataKey="detected" fill="#43d9ff" radius={[5, 5, 0, 0]} /></BarChart></ResponsiveContainer></ChartCard></div>{evidence.unusualIncrease && <div className="demo-banner warning"><AlertTriangle size={16} /><span><b>Observed increase:</b> {evidence.unusualIncrease.latest.detected} records on {evidence.unusualIncrease.latest.day}, compared with a previous-day average of {evidence.unusualIncrease.baselineAverage}. This is a count-based signal, not a confirmed attack.</span></div>}<div className="section-head"><div><h3>Newest observed indicators</h3><p>Newest records by stored timestamp; not proof that the indicators are newly created or malicious.</p></div></div><div className="signal-grid">{evidence.newest.map(({ record, date }) => <div className="signal-card" key={record.id}><div className="signal-title"><Sparkles size={17} /><h3>{record.host || record.malwareUrl || record.name || record.id}</h3></div><p>{record.category || 'Unclassified'} record observed at {formatFirestoreDate(date)}.</p><div className="signal-foot"><span>Source <b>{record.source || 'Firestore'}</b></span></div></div>)}</div><div className="section-head"><div><h3>Observed category signals</h3><p>Prioritized only by the number of authenticated Firestore records.</p></div></div><div className="signal-grid">{counts.map(([name, count]) => <div className="signal-card" key={name}><div className="signal-title"><Sparkles size={17} /><h3>{name}</h3><span className="trend-up">{count}</span></div><p>{count} record{count === 1 ? '' : 's'} currently use this category. This is an observational trend signal.</p><div className="signal-foot"><span>Evidence source <b>Firestore</b></span></div></div>)}</div></>
  return <><PageIntro eyebrow="Early warning system" title="Emerging threats"><span className="sample-label">TREND SIGNALS, NOT CONFIRMED ATTACKS</span> These signals summarize categories present in authenticated Firestore records; they are not external threat intelligence or attack confirmation.</PageIntro><FirestoreNotice kind="live" message={`Trend summary uses ${normalized.length} authenticated Firestore threat records.`} /><div className="grid-two analytics"><ChartCard title="Current category concentration" subtitle="Counts in the current Firestore workspace"><ResponsiveContainer width="100%" height={260}><BarChart layout="vertical" data={counts.map(([name, value]) => ({ name, value }))}><CartesianGrid stroke="#1d3048" horizontal={false} /><XAxis type="number" allowDecimals={false} tick={{ fill: '#7589a3', fontSize: 11 }} axisLine={false} tickLine={false} /><YAxis dataKey="name" type="category" tick={{ fill: '#aabbd0', fontSize: 11 }} width={110} axisLine={false} tickLine={false} /><Bar dataKey="value" fill="#8b7cff" radius={[0, 5, 5, 0]} /></BarChart></ResponsiveContainer></ChartCard><ChartCard title="Evidence boundary" subtitle="What this MVP can and cannot establish"><div className="signal-card evidence-card"><div className="signal-title"><Sparkles size={17} /><h3>Observed concentration</h3></div><p>The page identifies categories with more stored records. It does not infer attack growth, attribution, severity, or real-world confirmation.</p><div className="signal-foot"><span>Records analyzed <b>{normalized.length}</b></span><span>External feeds <b>Not connected</b></span></div></div></ChartCard></div><div className="section-head"><div><h3>Potential signals</h3><p>Prioritized only by record count in the current authenticated workspace.</p></div></div><div className="signal-grid">{counts.map(([name, count]) => <div className="signal-card" key={name}><div className="signal-title"><Sparkles size={17} /><h3>{name}</h3><span className="trend-up">{count}</span></div><p>{count} record{count === 1 ? '' : 's'} currently use this category. This is a trend indicator, not a confirmed attack.</p><div className="signal-foot"><span>Evidence source <b>Firestore</b></span></div></div>)}</div></>
}

function Emerging() {
  const { records, loading, error } = useRealtimeThreats()
  const [sourceRecords, setSourceRecords] = useState({})
  const [sourceLoading, setSourceLoading] = useState(false)
  const [sourceError, setSourceError] = useState('')
  const [analysis, setAnalysis] = useState(null)
  const [analysisLoading, setAnalysisLoading] = useState(false)
  const [analysisError, setAnalysisError] = useState('')
  const urlhausRecords = sourceRecords.URLhaus || []
  const emergingRecords = mergeEmergingRecords(records, urlhausRecords)
  const verifiedRecords = emergingRecords.filter(isVerifiedUrlhausRecord)

  useEffect(() => {
    if (loading || error) return undefined
    let active = true
    setSourceLoading(true)
    setSourceError('')
    Promise.allSettled(EMERGING_CATEGORY_SOURCES.map(({ source }) => getThreatRecordsBySource(source).then((loadedRecords) => [source, loadedRecords])))
      .then((results) => {
        const loadedSources = results.filter((result) => result.status === 'fulfilled').map((result) => result.value)
        const rejected = results.find((result) => result.status === 'rejected')
        if (active) {
          setSourceRecords(Object.fromEntries(loadedSources))
          if (rejected) setSourceError(rejected.reason?.message || 'Unable to load one or more threat intelligence sources.')
        }
      })
      .finally(() => { if (active) setSourceLoading(false) })
    return () => { active = false }
  }, [loading, error])

  useEffect(() => {
    if (loading || error || sourceLoading) {
      setAnalysis(null)
      setAnalysisLoading(false)
      return undefined
    }
    const currentVerifiedRecords = mergeEmergingRecords(records, urlhausRecords).filter(isVerifiedUrlhausRecord)
    if (!currentVerifiedRecords.length) {
      setAnalysis(null)
      setAnalysisError('No verified URLhaus records are available for analysis.')
      return undefined
    }
    let active = true
    setAnalysisLoading(true)
    setAnalysisError('')
    analyzeEmergingThreats(currentVerifiedRecords.map(toEmergingDocument))
      .then((result) => { if (active) setAnalysis(result) })
      .catch((requestError) => { if (active) setAnalysisError(requestError.message) })
      .finally(() => { if (active) setAnalysisLoading(false) })
    return () => { active = false }
  }, [loading, error, records, urlhausRecords, sourceLoading])

  if (loading) return <><PageIntro eyebrow="Early warning system" title="Emerging threats">Waiting for authenticated Firestore records.</PageIntro><FirestoreNotice kind="loading" message="Checking the threats collection for trend evidence..." /></>
  const normalized = verifiedRecords.map(normalizeThreatRecord)
  const categoryCounts = countVerifiedCategoryRecords(sourceRecords)
  const evidence = buildEmergingEvidence(verifiedRecords)
  const topicCards = analysis?.analysis_status === 'available'
    ? analysis.models.flatMap((model) => model.topics.map((topic) => ({ ...topic, model: model.model })))
    : []
  const potentialIncreasingTopics = analysis?.analysis_status === 'available'
    ? (analysis.potential_increasing_topics || [])
    : []
  const potentialIncreasingTopicCount = potentialIncreasingTopics.length
  const topicTrendData = topicCards.flatMap((topic) => topic.trend.time_series.map((point) => ({ ...point, topic: `${topic.model} #${topic.topic_id + 1}` })))

  return <>
    <PageIntro eyebrow="Early warning system" title="Emerging threats"><span className="sample-label">VERIFIED URLHAUS OBSERVATIONS</span> These views separate verified URLhaus records from other Firestore records. Topic results are experimental language patterns, not confirmed attacks.</PageIntro>
    <FirestoreNotice kind="live" message={`${emergingRecords.length} Firestore records loaded; ${verifiedRecords.length} verified URLhaus records used for threat analytics.`} />
    {sourceError && <FirestoreNotice kind="error" message={`Threat intelligence records could not be loaded: ${sourceError}`} />}
    <div className="signal-grid">
      <div className="signal-card"><div className="signal-title"><Sparkles size={17} /><h3>Analysis status</h3></div><p>{analysisLoading ? 'LDA/NMF analysis is running.' : analysisError || (analysis?.analysis_status === 'available' ? 'LDA and NMF analysis available.' : analysis?.reason || 'Awaiting enough verified descriptions.')}</p><div className="signal-foot"><span>Documents analyzed <b>{analysis?.documents_analyzed ?? 'Pending'}</b></span></div></div>
      <div className="signal-card"><div className="signal-title"><AlertTriangle size={17} /><h3>Potential increasing topics</h3></div><p>{analysisLoading ? 'Waiting for topic trend analysis.' : analysis?.analysis_status === 'available' ? `${potentialIncreasingTopicCount} topic signal${potentialIncreasingTopicCount === 1 ? '' : 's'} met the increasing-trend criterion.` : 'No topic trend count is available until analysis completes.'}</p>{potentialIncreasingTopics.length > 0 && <div className="topic-signal-list">{potentialIncreasingTopics.map((topic) => <div key={`${topic.model}-${topic.topic_id}`}><b>{topic.model} topic {topic.topic_id + 1}</b><span>Keywords: {topic.terms.join(' · ')}</span></div>)}</div>}<div className="signal-foot"><span>Backend field <b>potential_increasing_topics</b></span></div></div>
    </div>
    <div className="section-head"><div><h3>Threat Intelligence Sources</h3><p>Category integrations available to CyberGuard. Source availability does not imply inclusion in the current LDA/NMF analysis.</p></div></div>
    <div className="signal-grid">{[...EMERGING_CATEGORY_SOURCES, { category: 'Spam', source: 'UCI SMS dataset' }].map(({ category, source }) => <div className="signal-card" key={category}><div className="signal-title"><Database size={17} /><h3>{category}</h3><span className="trend-up">{category === 'Spam' ? '—' : categoryCounts[category] ?? 0}</span></div><p>{category === 'Spam' ? 'Training dataset — no live threat records' : 'Verified Firestore threat records'}</p><div className="signal-foot"><span>Source <b>{source}</b></span></div></div>)}</div>
    <div className="chart-card panel"><div className="panel-head"><div><h3>Threat Activity Over Time</h3><p>Grouped by original URLhaus observation date</p></div></div><ResponsiveContainer width="100%" height={260}><BarChart data={evidence.activity}><CartesianGrid stroke="#1d3048" vertical={false} /><XAxis dataKey="day" tick={{ fill: '#7589a3', fontSize: 10 }} axisLine={false} tickLine={false} /><YAxis allowDecimals={false} tick={{ fill: '#7589a3', fontSize: 11 }} axisLine={false} tickLine={false} /><Tooltip contentStyle={{ background: '#101d30', border: '1px solid #28405d', borderRadius: 10 }} /><Bar dataKey="detected" fill="#43d9ff" radius={[5, 5, 0, 0]} /></BarChart></ResponsiveContainer></div>
    {evidence.unusualIncrease && <div className="demo-banner warning"><AlertTriangle size={16} /><span><b>Observed increase:</b> {evidence.unusualIncrease.latest.detected} records on {evidence.unusualIncrease.latest.day}, compared with a previous-day average of {evidence.unusualIncrease.baselineAverage}. This is a count-based signal, not a confirmed attack.</span></div>}
    <div className="section-head"><div><h3>Newest observed indicators</h3><p>Verified URLhaus records ordered by original observation date; not proof of newly discovered threats.</p></div></div>
    <div className="signal-grid">{evidence.newest.map(({ record, date }) => <div className="signal-card" key={record.id}><div className="signal-title"><Sparkles size={17} /><h3>{record.host || record.malwareUrl || record.name || record.id}</h3></div><p>{record.category || 'Unclassified'} observed at {formatFirestoreDate(date)}.</p><div className="signal-foot"><span>Source <b>{record.source || 'Firestore'}</b></span><span>External ID <b>{record.externalId ?? '—'}</b></span></div></div>)}</div>
    <div className="section-head"><div><h3>Experimental topic analysis</h3><p>LDA and NMF extract recurring terms from verified URLhaus descriptions. Increasing topics are potential signals only.</p></div></div>
    {topicCards.length ? <div className="signal-grid">{topicCards.map((topic) => <div className="signal-card" key={`${topic.model}-${topic.topic_id}`}><div className="signal-title"><Sparkles size={17} /><h3>{topic.model} topic {topic.topic_id + 1}</h3><span className="trend-up">{topic.document_count}</span></div><p>{topic.terms.join(' · ')}</p><div className="signal-foot"><span>Trend <b>{topic.trend.direction}</b></span><span>Evidence <b>{topic.trend.status}</b></span></div></div>)}</div> : <div className="panel empty">{analysisError || analysis?.reason || 'Topic analysis is unavailable until enough verified descriptions are available.'}</div>}
    {topicTrendData.length > 0 && <div className="chart-card panel"><div className="panel-head"><div><h3>Topic frequency over time</h3><p>Observed document counts assigned to each unsupervised topic.</p></div></div><ResponsiveContainer width="100%" height={260}><BarChart data={topicTrendData}><CartesianGrid stroke="#1d3048" vertical={false} /><XAxis dataKey="date" tick={{ fill: '#7589a3', fontSize: 10 }} axisLine={false} tickLine={false} /><YAxis allowDecimals={false} tick={{ fill: '#7589a3', fontSize: 11 }} axisLine={false} tickLine={false} /><Tooltip contentStyle={{ background: '#101d30', border: '1px solid #28405d', borderRadius: 10 }} /><Bar dataKey="count" fill="#f6b75d" radius={[4, 4, 0, 0]} /></BarChart></ResponsiveContainer></div>}
    {analysis?.potential_increasing_topics?.length > 0 && <div className="demo-banner warning"><AlertTriangle size={16} /><span><b>Potential increasing topics:</b> {analysis.potential_increasing_topics.map((topic) => `${topic.model} #${topic.topic_id + 1}: ${topic.terms.slice(0, 4).join(', ')}`).join(' · ')}. These are unsupervised trend signals, not confirmed attacks.</span></div>}
    <div className="section-head"><div><h3>Observed category signals</h3><p>Counts represent available verified observations, not confirmed active attacks.</p></div></div>
    <div className="signal-grid">{[...EMERGING_CATEGORY_SOURCES, { category: 'Spam', source: 'UCI SMS dataset' }].map(({ category, source }) => { const count = categoryCounts[category] ?? 0; const trainingOnly = category === 'Spam'; return <div className="signal-card" key={category}><div className="signal-title"><Sparkles size={17} /><h3>{category}</h3><span className="trend-up">{trainingOnly ? '—' : count}</span></div><p>{trainingOnly ? 'Training dataset — no live threat records' : `${count} verified ${source} record${count === 1 ? '' : 's'} available.`}</p><div className="signal-foot"><span>Source <b>{source}</b></span></div></div> })}</div>
  </>
}

function DemoEmerging({ error }) {
  const trend = [{ day: 'Mon', discussions: 34, baseline: 28 }, { day: 'Tue', discussions: 41, baseline: 30 }, { day: 'Wed', discussions: 38, baseline: 29 }, { day: 'Thu', discussions: 62, baseline: 31 }, { day: 'Fri', discussions: 74, baseline: 33 }, { day: 'Sat', discussions: 89, baseline: 34 }, { day: 'Sun', discussions: 104, baseline: 35 }]
  return <><PageIntro eyebrow="Early warning system" title="Emerging threats"><span className="sample-label">SAMPLE PREDICTIONS</span> No Firestore threat records are available, so this page is showing demonstration signals only.</PageIntro>{error && <FirestoreNotice kind="error" message={error} />}<div className="demo-banner warning"><AlertTriangle size={16} /><span><b>Important:</b> These are sample predictions for demonstration only. Validate signals with trusted intelligence before taking action.</span></div><div className="grid-two analytics"><ChartCard title="Discussion velocity" subtitle="Demonstration activity compared with a demonstration baseline"><ResponsiveContainer width="100%" height={260}><AreaChart data={trend}><CartesianGrid stroke="#1d3048" vertical={false} /><XAxis dataKey="day" tick={{ fill: '#7589a3', fontSize: 11 }} axisLine={false} tickLine={false} /><YAxis tick={{ fill: '#7589a3', fontSize: 11 }} axisLine={false} tickLine={false} /><Tooltip contentStyle={{ background: '#101d30', border: '1px solid #28405d', borderRadius: 10 }} /><Area type="monotone" dataKey="discussions" stroke="#f6b75d" fill="#f6b75d" fillOpacity=".12" /><Area type="monotone" dataKey="baseline" stroke="#647991" strokeDasharray="4 4" fill="none" /></AreaChart></ResponsiveContainer></ChartCard><ChartCard title="Activity by topic" subtitle="Demonstration topics only"><ResponsiveContainer width="100%" height={260}><BarChart layout="vertical" data={[{ name: 'AI prompt injection', value: 86 }, { name: 'Edge router exploit', value: 72 }, { name: 'Cloud token theft', value: 58 }, { name: 'IoT firmware', value: 43 }]}><CartesianGrid stroke="#1d3048" horizontal={false} /><XAxis type="number" tick={{ fill: '#7589a3', fontSize: 11 }} axisLine={false} tickLine={false} /><YAxis dataKey="name" type="category" tick={{ fill: '#aabbd0', fontSize: 11 }} width={110} axisLine={false} tickLine={false} /><Bar dataKey="value" fill="#8b7cff" radius={[0, 5, 5, 0]} /></BarChart></ResponsiveContainer></ChartCard></div><div className="section-head"><div><h3>Potential emerging signals</h3><p>Demonstration content only; no real-time threat intelligence is connected.</p></div></div></>
}
function EmptyEmerging({ error }) { return <><PageIntro eyebrow="Early warning system" title="Emerging threats"><span className="sample-label">NO OBSERVATIONAL DATA</span> This page uses authenticated Firestore threat records only. No records are available for trend analysis.</PageIntro><FirestoreNotice kind={error ? 'error' : 'empty'} message={error || 'No Firestore threat records are available.'} /><div className="panel empty">Trend charts, category counts and newly observed indicators will appear after real Firestore threat records are available.</div></> }
function Alerts({ query }) {
  const { records, loading, error } = useRealtimeAlerts()
  if (loading) return <><PageIntro eyebrow="Response center" title="Alerts & notifications">Connecting to the authenticated Firestore workspace.</PageIntro><FirestoreNotice kind="loading" message="Waiting for the alerts collection snapshot..." /></>
  if (records.length) return <LiveAlerts query={query} records={dedupeAlerts(sortThreatRecords(records.map(normalizeAlertRecord)))} />
  return <><FirestoreNotice kind={error ? 'error' : 'empty'} message={error || 'No alert records exist in the authenticated Firestore alerts collection yet.'} /><EmptyAlerts /></>
}

function EmptyAlerts() { return <><PageIntro eyebrow="Response center" title="Alerts & notifications">No Firestore alert records are available. Alerts are generated by trusted backend ingestion and classification workflows.</PageIntro><div className="panel empty">No Firestore alerts are available.</div></> }

function LiveAlerts({ query, records }) {
  const [busyId, setBusyId] = useState('')
  const [actionError, setActionError] = useState('')
  const [olderAlerts, setOlderAlerts] = useState([])
  const [nextCursor, setNextCursor] = useState(null)
  const [hasMore, setHasMore] = useState(true)
  const [loadingOlder, setLoadingOlder] = useState(false)
  const [olderError, setOlderError] = useState('')
  const allRecords = mergeAlertRecords(records, olderAlerts)
  const visible = allRecords.filter((alert) => !query || `${alert.title} ${alert.detail} ${alert.priority}`.toLowerCase().includes(query.toLowerCase()))
  const loadOlder = async () => {
    if (loadingOlder || !hasMore) return
    setLoadingOlder(true)
    setOlderError('')
    try {
      const page = await getAlertRecordsPage(nextCursor || getAlertPaginationCursor())
      const normalized = page.records.map(normalizeAlertRecord)
      setOlderAlerts((current) => mergeAlertRecords(current, normalized))
      setNextCursor(page.cursor)
      setHasMore(page.hasMore && Boolean(page.cursor))
    } catch (error) {
      setOlderError(error.message || 'Older alerts could not be loaded.')
    } finally {
      setLoadingOlder(false)
    }
  }
  const markRead = async (alert) => {
    setBusyId(alert.id)
    setActionError('')
    try { await markAlertRead(alert.id) } catch (error) { setActionError(error.message) } finally { setBusyId('') }
  }
  return <><PageIntro eyebrow="Response center" title="Alerts & notifications">Realtime alert records from the authenticated Firestore alerts collection. Alert updates are managed by the trusted Flask backend.</PageIntro>{actionError && <FirestoreNotice kind="error" message={actionError} />}{olderError && <FirestoreNotice kind="error" message={olderError} />}<FirestoreNotice kind="live" message={`${allRecords.length} alert record${allRecords.length === 1 ? '' : 's'} loaded from Firestore.`} /><div className="alert-summary"><div><b>{allRecords.filter((alert) => !alert.read).length}</b><span>Unread alerts</span></div><div><b>{allRecords.filter((alert) => alert.priority === 'Critical').length}</b><span>Critical priority</span></div><div><b>{allRecords.length}</b><span>Firestore records</span></div><div><b>Live</b><span>Listener status</span></div></div><div className="panel alert-panel"><div className="panel-head"><div><h3>Alert inbox</h3><p>Most recent notifications first.</p></div><div className="filter-pills"><button className="active">All</button></div></div>{visible.length ? visible.map((alert) => <div className={`alert-row ${alert.read ? 'read' : ''}`} key={alert.id}><div className={`alert-dot ${alert.priority.toLowerCase()}`}><Bell size={16} /></div><div className="alert-copy"><div><h3>{alert.title}</h3><span className={`priority ${alert.priority.toLowerCase()}`}>{alert.priority}</span></div><p>{alert.detail}</p><small>{alert.time}</small></div>{!alert.read && <button className="text-action" type="button" onClick={() => markRead(alert)} disabled={busyId === alert.id}>{busyId === alert.id ? 'Saving...' : 'Mark as read'}</button>}</div>) : <div className="empty">No Firestore alerts match the current filter.</div>}{hasMore && <div className="alert-pagination"><button className="outline-btn" type="button" onClick={loadOlder} disabled={loadingOlder}>{loadingOlder ? 'Loading older alerts...' : 'Load Older Alerts'}</button></div>}</div></>
}

function LiveAlertsLegacy({ query, records }) {
  const visible = records.filter((alert) => !query || `${alert.title} ${alert.detail} ${alert.priority}`.toLowerCase().includes(query.toLowerCase()))
  return <><PageIntro eyebrow="Response center" title="Alerts & notifications">Realtime alert records from the authenticated Firestore alerts collection. Alert updates are managed by the trusted Flask backend.</PageIntro><FirestoreNotice kind="live" message={`${records.length} alert record${records.length === 1 ? '' : 's'} loaded from Firestore.`} /><div className="alert-summary"><div><b>{records.filter((alert) => !alert.read).length}</b><span>Unread alerts</span></div><div><b>{records.filter((alert) => alert.priority === 'Critical').length}</b><span>Critical priority</span></div><div><b>{records.length}</b><span>Firestore records</span></div><div><b>Live</b><span>Listener status</span></div></div><div className="panel alert-panel"><div className="panel-head"><div><h3>Alert inbox</h3><p>Most recent notifications first.</p></div><div className="filter-pills"><button className="active">All</button></div></div>{visible.map((alert) => <div className={`alert-row ${alert.read ? 'read' : ''}`} key={alert.id}><div className={`alert-dot ${alert.priority.toLowerCase()}`}><Bell size={16} /></div><div className="alert-copy"><div><h3>{alert.title}</h3><span className={`priority ${alert.priority.toLowerCase()}`}>{alert.priority}</span></div><p>{alert.detail}</p><small>{alert.time}</small></div></div>)}</div></>
}

function LegacySampleAlerts({ query }) { const [alerts, setAlerts] = useState([{ title: 'Ransomware behavior detected', detail: 'LockBit affiliate pattern matched on endpoint group E-14.', priority: 'Critical', time: '12 min ago', read: false }, { title: 'Phishing cluster accelerating', detail: 'Credential harvest kit mentions increased 84% in 24 hours.', priority: 'High', time: '36 min ago', read: false }, { title: 'New data source heartbeat', detail: 'ThreatFox demonstration connector reported a healthy heartbeat.', priority: 'Medium', time: '2 hr ago', read: true }, { title: 'Weekly report is ready', detail: 'Your weekly classification summary is available to review.', priority: 'Low', time: 'Yesterday', read: true }]); const visible = alerts.filter(a => !query || `${a.title} ${a.detail} ${a.priority}`.toLowerCase().includes(query.toLowerCase())); return <><PageIntro eyebrow="Response center" title="Alerts & notifications" action={<button className="outline-btn" onClick={() => setAlerts(a => a.map(x => ({ ...x, read: true })))}>Mark all as read</button>}>Triage model events and workspace notifications. Actions update this local demonstration state.</PageIntro><div className="alert-summary"><div><b>{alerts.filter(a => !a.read).length}</b><span>Unread alerts</span></div><div><b>01</b><span>Critical priority</span></div><div><b>04</b><span>Last 24 hours</span></div><div><b>99.2%</b><span>Delivery health</span></div></div><div className="panel alert-panel"><div className="panel-head"><div><h3>Alert inbox</h3><p>Most recent notifications first.</p></div><div className="filter-pills"><button className="active">All</button><button>Unread</button><button>Critical</button></div></div>{visible.map((a, i) => <div className={`alert-row ${a.read ? 'read' : ''}`} key={i}><div className={`alert-dot ${a.priority.toLowerCase()}`}><Bell size={16} /></div><div className="alert-copy"><div><h3>{a.title}</h3><span className={`priority ${a.priority.toLowerCase()}`}>{a.priority}</span></div><p>{a.detail}</p><small>{a.time}</small></div>{!a.read && <button className="text-action" onClick={() => setAlerts(all => all.map((x, n) => n === i ? { ...x, read: true } : x))}>Mark as read</button>}</div>)}</div></> }

function SampleAlerts({ query }) {
  const [filter, setFilter] = useState('All')
  const [alerts, setAlerts] = useState([{ title: 'Ransomware behavior detected', detail: 'LockBit affiliate pattern matched on endpoint group E-14.', priority: 'Critical', time: '12 min ago', read: false }, { title: 'Phishing cluster accelerating', detail: 'Credential harvest kit mentions increased 84% in 24 hours.', priority: 'High', time: '36 min ago', read: false }, { title: 'New data source heartbeat', detail: 'ThreatFox demonstration connector reported a healthy heartbeat.', priority: 'Medium', time: '2 hr ago', read: true }, { title: 'Weekly report is ready', detail: 'Your weekly classification summary is available to review.', priority: 'Low', time: 'Yesterday', read: true }])
  const visible = alerts.filter((alert) => (!query || `${alert.title} ${alert.detail} ${alert.priority}`.toLowerCase().includes(query.toLowerCase())) && (filter === 'All' || (filter === 'Unread' && !alert.read) || alert.priority === filter))
  const markRead = (index) => setAlerts((current) => current.map((alert, itemIndex) => itemIndex === index ? { ...alert, read: true } : alert))
  return <><PageIntro eyebrow="Response center" title="Alerts & notifications" action={<button className="outline-btn" onClick={() => setAlerts((current) => current.map((alert) => ({ ...alert, read: true })))}>Mark all as read</button>}>Triage model events and workspace notifications. Actions update this local demonstration state.</PageIntro><div className="alert-summary"><div><b>{alerts.filter((alert) => !alert.read).length}</b><span>Unread alerts</span></div><div><b>01</b><span>Critical priority</span></div><div><b>04</b><span>Last 24 hours</span></div><div><b>99.2%</b><span>Delivery health</span></div></div><div className="panel alert-panel"><div className="panel-head"><div><h3>Alert inbox</h3><p>Most recent notifications first.</p></div><div className="filter-pills">{['All', 'Unread', 'Critical'].map((item) => <button className={filter === item ? 'active' : ''} key={item} onClick={() => setFilter(item)}>{item}</button>)}</div></div>{visible.length ? visible.map((alert, index) => <div className={`alert-row ${alert.read ? 'read' : ''}`} key={alert.title}><div className={`alert-dot ${alert.priority.toLowerCase()}`}><Bell size={16} /></div><div className="alert-copy"><div><h3>{alert.title}</h3><span className={`priority ${alert.priority.toLowerCase()}`}>{alert.priority}</span></div><p>{alert.detail}</p><small>{alert.time}</small></div>{!alert.read && <button className="text-action" onClick={() => markRead(alerts.indexOf(alert))}>Mark as read</button>}</div>) : <div className="empty">No demonstration alerts match this filter.</div>}</div></>
}
function URLhausIngestionControl() {
  const URLHAUS_LAST_SUCCESS_KEY = 'cyberguard.urlhaus.lastSuccess'
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [lastSuccess, setLastSuccess] = useState(() => { try { return window.localStorage.getItem(URLHAUS_LAST_SUCCESS_KEY) || 'Not fetched on this browser' } catch { return 'Not fetched on this browser' } })

  const fetchThreats = async () => {
    setBusy(true)
    setResult(null)
    setError('')
    try {
      setResult(await ingestUrlhaus())
      const completedAt = new Date().toLocaleString()
      setLastSuccess(completedAt)
      try { window.localStorage.setItem(URLHAUS_LAST_SUCCESS_KEY, completedAt) } catch { /* Browser storage is optional. */ }
    } catch (ingestionError) {
      setError(ingestionError.message)
    } finally {
      setBusy(false)
    }
  }

  return <div className="urlhaus-ingestion"><button className="primary-btn" type="button" onClick={fetchThreats} disabled={busy}>{busy ? 'Fetching URLhaus...' : 'Fetch URLhaus Threats'}</button><small>Last successful fetch on this browser: {lastSuccess}</small>{result && <div className="urlhaus-result" role="status" aria-live="polite"><span>Fetched <b>{result.fetched}</b></span><span>Imported <b>{result.imported}</b></span><span>Duplicates <b>{result.duplicates}</b></span>{typeof result.alerts_imported === 'number' && <span>Alerts <b>{result.alerts_imported}</b></span>}</div>}{error && <div className="firestore-notice error" role="alert"><AlertTriangle size={15} /><span>{error}</span></div>}</div>
}

function PhishingDatabaseIngestionControl({ onSuccess }) {
  const LAST_SUCCESS_KEY = 'cyberguard.phishingDatabase.lastSuccess'
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [lastSuccess, setLastSuccess] = useState(() => { try { return window.localStorage.getItem(LAST_SUCCESS_KEY) || '' } catch { return '' } })

  const fetchThreats = async () => {
    setBusy(true)
    setResult(null)
    setError('')
    try {
      const response = await ingestPhishingDatabase()
      setResult(response)
      onSuccess?.()
      const completedAt = new Date().toLocaleString()
      setLastSuccess(completedAt)
      try { window.localStorage.setItem(LAST_SUCCESS_KEY, completedAt) } catch { /* Browser storage is optional. */ }
    } catch (ingestionError) {
      setError(ingestionError.message)
    } finally {
      setBusy(false)
    }
  }

  return <div className="urlhaus-ingestion"><button className="primary-btn" type="button" onClick={fetchThreats} disabled={busy}>{busy ? 'Fetching Phishing.Database...' : 'Fetch Phishing.Database'}</button><small>{lastSuccess ? `Last successful fetch: ${lastSuccess}` : 'No successful fetch on this browser yet.'}</small>{result && <div className="urlhaus-result" role="status" aria-live="polite"><span>Processed <b>{result.processed}</b></span><span>Imported <b>{result.imported}</b></span><span>Duplicates <b>{result.duplicates}</b></span><span>Remaining <b>{result.remaining}</b></span><span>Skipped <b>{result.skipped}</b></span><span>Failed <b>{result.failed}</b></span></div>}{result?.has_more && <small role="status">More Phishing.Database records remain. Fetch again to continue from the saved Firestore cursor.</small>}{error && <div className="firestore-notice error" role="alert"><AlertTriangle size={15} /><span>{error}</span></div>}</div>
}

function PhishingDatabaseSource() {
  const [configured, setConfigured] = useState(() => { try { return Boolean(window.localStorage.getItem('cyberguard.phishingDatabase.lastSuccess')) } catch { return false } })
  return <div className="source-card"><div className="source-card-top"><div className="source-logo violet">PD</div><span className="source-status violet"><i />{configured ? 'Configured' : 'Ready to configure'}</span></div><h3>Phishing.Database</h3><p>Active phishing URL intelligence for the Phishing category. Feed entries are periodically updated and are not independently verified attacks.</p><div className="source-foot"><span>Category</span><b>Phishing</b></div><PhishingDatabaseIngestionControl onSuccess={() => setConfigured(true)} /></div>
}

function RansomwareLiveIngestionControl({ onSuccess }) {
  const LAST_SUCCESS_KEY = 'cyberguard.ransomwareLive.lastSuccess'
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [lastSuccess, setLastSuccess] = useState(() => { try { return window.localStorage.getItem(LAST_SUCCESS_KEY) || '' } catch { return '' } })

  const fetchThreats = async () => {
    setBusy(true)
    setResult(null)
    setError('')
    try {
      const response = await ingestRansomwareLive()
      setResult(response)
      onSuccess?.()
      const completedAt = new Date().toLocaleString()
      setLastSuccess(completedAt)
      try { window.localStorage.setItem(LAST_SUCCESS_KEY, completedAt) } catch { /* Browser storage is optional. */ }
    } catch (ingestionError) {
      setError(ingestionError.message)
    } finally {
      setBusy(false)
    }
  }

  return <div className="urlhaus-ingestion"><button className="primary-btn" type="button" onClick={fetchThreats} disabled={busy}>{busy ? 'Fetching Ransomware.live...' : 'Fetch Ransomware.live'}</button><small>{lastSuccess ? `Last successful fetch: ${lastSuccess}` : 'No successful fetch on this browser yet.'}</small>{result && <div className="urlhaus-result" role="status" aria-live="polite"><span>Fetched <b>{result.fetched}</b></span><span>Processed <b>{result.processed}</b></span><span>Imported <b>{result.imported}</b></span><span>Duplicates <b>{result.duplicates}</b></span><span>Skipped <b>{result.skipped}</b></span><span>Failed <b>{result.failed}</b></span></div>}{error && <div className="firestore-notice error" role="alert"><AlertTriangle size={15} /><span>{error}</span></div>}</div>
}

function RansomwareLiveSource() {
  const [configured, setConfigured] = useState(() => { try { return Boolean(window.localStorage.getItem('cyberguard.ransomwareLive.lastSuccess')) } catch { return false } })
  return <div className="source-card"><div className="source-card-top"><div className="source-logo red">RL</div><span className="source-status amber"><i />{configured ? 'Configured' : 'Ready to fetch'}</span></div><h3>Ransomware.live</h3><p>Recent reported victim claims for the Ransomware category. Claims are not independently verified infections.</p><div className="source-foot"><span>Category</span><b>Ransomware</b></div><RansomwareLiveIngestionControl onSuccess={() => setConfigured(true)} /></div>
}

function ThreatFoxIngestionControl({ onSuccess }) {
  const LAST_SUCCESS_KEY = 'cyberguard.threatFox.lastSuccess'
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [lastSuccess, setLastSuccess] = useState(() => { try { return window.localStorage.getItem(LAST_SUCCESS_KEY) || '' } catch { return '' } })

  const fetchThreats = async () => {
    setBusy(true)
    setResult(null)
    setError('')
    try {
      const response = await ingestThreatFox()
      setResult(response)
      onSuccess?.()
      const completedAt = new Date().toLocaleString()
      setLastSuccess(completedAt)
      try { window.localStorage.setItem(LAST_SUCCESS_KEY, completedAt) } catch { /* Browser storage is optional. */ }
    } catch (ingestionError) {
      setError(ingestionError.message)
    } finally {
      setBusy(false)
    }
  }

  return <div className="urlhaus-ingestion"><button className="primary-btn" type="button" onClick={fetchThreats} disabled={busy}>{busy ? 'Fetching ThreatFox...' : 'Fetch ThreatFox'}</button><small>{lastSuccess ? `Last successful fetch: ${lastSuccess}` : 'No successful fetch on this browser yet.'}</small>{result && <div className="urlhaus-result" role="status" aria-live="polite"><span>Fetched <b>{result.fetched}</b></span><span>Processed this batch <b>{result.processed}</b></span><span>Processed total <b>{result.processed_total ?? result.processed}</b></span><span>Remaining eligible <b>{result.remaining ?? '—'}</b></span><span>Imported <b>{result.imported}</b></span><span>Duplicates <b>{result.duplicates}</b></span><span>Skipped <b>{result.skipped}</b></span><span>Failed <b>{result.failed}</b></span></div>}{result?.has_more && <small role="status">More eligible Botnet C2 records remain. Fetch again to continue from the saved cursor.</small>}{result && !result.has_more && <small role="status">No eligible Botnet C2 records remain in the current ThreatFox window.</small>}{error && <div className="firestore-notice error" role="alert"><AlertTriangle size={15} /><span>{error}</span></div>}</div>
}

function ThreatFoxSource() {
  const [configured, setConfigured] = useState(() => { try { return Boolean(window.localStorage.getItem('cyberguard.threatFox.lastSuccess')) } catch { return false } })
  return <div className="source-card"><div className="source-card-top"><div className="source-logo cyan">TF</div><span className="source-status cyan"><i />{configured ? 'Configured' : 'Ready to fetch'}</span></div><h3>ThreatFox</h3><p>Recent community botnet command-and-control IOCs. Only <code>botnet_cc</code> records are imported.</p><div className="source-foot"><span>Category</span><b>Botnets</b></div><ThreatFoxIngestionControl onSuccess={() => setConfigured(true)} /></div>
}

function Sources() {
  const sources = [['URLhaus', 'Malware URL intelligence and payload context.', 'Configured', 'Use fetch below', 'cyan'], ['Public Cybersecurity Datasets', 'Curated research datasets for model evaluation.', 'Local data', 'Prepared locally', 'violet']]
  return <><PageIntro eyebrow="Intelligence inputs" title="Data sources"><span className="sample-label">SOURCE STATUS</span> URLhaus, Phishing.Database, Ransomware.live and ThreatFox use protected Flask ingestion endpoints; other connectors remain demonstrations.</PageIntro><div className="source-grid">{sources.map(([name, desc, status, updated, tone]) => <div className="source-card" key={name}><div className="source-card-top"><div className={`source-logo ${tone}`}>{name.slice(0, 2).toUpperCase()}</div><span className={`source-status ${tone}`}><i />{status}</span></div><h3>{name}</h3><p>{desc}</p><div className="source-foot"><span>Last updated</span><b>{updated}</b></div>{name === 'URLhaus' ? <URLhausIngestionControl /> : <button className="source-btn" type="button" onClick={() => alert(`${name}: demonstration source details`)}>View source details <ChevronRight size={15} /></button>}</div>)}<PhishingDatabaseSource /><RansomwareLiveSource /><ThreatFoxSource /></div></>
}
function Reports() {
  const { records, loading, error } = useRealtimeThreats()
  const { records: alertRecords, loading: alertsLoading, error: alertsError } = useRealtimeAlerts()
  const { data: categoryCounts, loading: countsLoading, error: countsError } = useCategoryCounts()
  const [generatedAt, setGeneratedAt] = useState('')
  const [reportSnapshot, setReportSnapshot] = useState(null)
  const [generating, setGenerating] = useState(false)
  const [generationError, setGenerationError] = useState('')
  const [generationMessage, setGenerationMessage] = useState('')
  if (loading || alertsLoading) return <><PageIntro eyebrow="Security intelligence & analytics" title="CyberGuard Security Intelligence & Analytics Center">Loading authenticated Firestore threat and alert records.</PageIntro><FirestoreNotice kind="loading" message="Waiting for live report data..." /></>
  const reportThreatRecords = reportSnapshot?.threatRecords || records
  const reportAlertRecords = reportSnapshot?.alertRecords || alertRecords
  const allNormalized = reportThreatRecords.map(normalizeThreatRecord)
  const filtered = allNormalized
  const filteredRaw = reportThreatRecords
  const filteredAlerts = reportAlertRecords
  const counts = filtered.reduce((result, record) => { result[record.category] = (result[record.category] || 0) + 1; return result }, {})
  const statusRecords = filteredRaw.filter((record) => typeof record.status === 'string' && record.status.trim()).map((record) => record.status.trim())
  const resolvedStatuses = new Set(['resolved', 'closed', 'complete', 'completed'])
  const active = statusRecords.length ? statusRecords.filter((status) => !resolvedStatuses.has(status.toLowerCase())).length : null
  const download = () => { const rows = [['Record ID', 'Category', 'Source', 'Status', 'Severity', 'Timestamp', 'Name', 'URLhaus URL'], ...filtered.map((record) => [record.id, record.category, record.source, record.status, record.severity, record.date, record.name, record.malwareUrl || ''])]; const blob = new Blob([rows.map((row) => row.map(reportCsvCell).join(',')).join('\n')], { type: 'text/csv;charset=utf-8' }); const url = URL.createObjectURL(blob); const anchor = document.createElement('a'); anchor.href = url; anchor.download = 'cyberguard-security-intelligence-report.csv'; anchor.click(); URL.revokeObjectURL(url) }
  const generateReport = async () => {
    if (generating) return
    setGenerating(true)
    setGenerationError('')
    setGenerationMessage('')
    try {
      const [freshThreatRecords, freshAlertRecords] = await Promise.all([getThreatRecords(), getAlertRecords()])
      setReportSnapshot({ threatRecords: freshThreatRecords, alertRecords: freshAlertRecords })
      setGeneratedAt(new Date().toLocaleString('en-IN', { dateStyle: 'medium', timeStyle: 'short' }))
      setGenerationMessage(`Report generated from ${freshThreatRecords.length} threat and ${freshAlertRecords.length} alert records.`)
    } catch (generationFailure) {
      setGenerationError(generationFailure?.message || 'The report could not be generated from Firestore.')
    } finally {
      setGenerating(false)
    }
  }
  const countValue = (category) => countsLoading || !categoryCounts ? '—' : String(categoryCounts.live_threats?.[category] ?? 0)
  const totalCount = countsLoading || !categoryCounts ? '—' : String(categoryCounts.live_threat_total ?? 0)
  const reportScopeMessage = reportSnapshot
    ? `${filtered.length} of ${reportThreatRecords.length} threat records included in this complete report.`
    : `Latest ${reportThreatRecords.length} threat records shown in preview. Generate a complete report to include all available records.`
  return <div className="report-center">
    <PageIntro eyebrow="Simple security reporting" title="CyberGuard Reports" action={<div className="button-group"><button className="outline-btn" onClick={download} disabled={!filtered.length}><Download size={16} /> Export CSV</button><button className="primary-btn" onClick={() => window.print()}><Download size={16} /> Download PDF</button></div>}>See the threats stored in Firestore, then generate a complete report when you need every record.</PageIntro>
    {error && <FirestoreNotice kind="error" message={error} />}
    {countsError && <FirestoreNotice kind="error" message="Live threat totals are temporarily unavailable. Try again shortly." />}
    {!reportThreatRecords.length && <div className="panel empty report-empty-state"><FileBarChart size={28} /><h3>No threat intelligence yet</h3><p>Generate a report after threat records are available in authenticated Firestore. No placeholder statistics are shown.</p></div>}
    {alertsError && <FirestoreNotice kind="error" message={`Threat data loaded, but alerts could not be read: ${alertsError}`} />}
    <div className="stats-grid report-counts"><StatCard icon={ShieldAlert} label="Total threats found" value={totalCount} change="Live" caption="All Firestore threat records" tone="cyan" /><StatCard icon={Shield} label="Malware" value={countValue('Malware')} change="Live" caption="Threat records" tone="violet" /><StatCard icon={Globe2} label="Phishing" value={countValue('Phishing')} change="Live" caption="Threat records" tone="amber" /><StatCard icon={Bot} label="Botnets" value={countValue('Botnets')} change="Live" caption="Threat records" tone="amber" /><StatCard icon={Zap} label="Ransomware" value={countValue('Ransomware')} change="Live" caption="Threat records" tone="red" /></div>
    <div className="report-actions-row"><button className="primary-btn generate-report-btn" type="button" onClick={generateReport} disabled={generating}><FileBarChart size={15} /> {generating ? 'Generating report…' : 'Generate Report'}</button></div>
    {generationMessage && <div className="report-generation-message success"><CheckCircle2 size={15} />{generationMessage}</div>}
    {generationError && <div className="report-generation-message error"><AlertTriangle size={15} />{generationError}</div>}
    <FirestoreNotice kind="live" message={reportScopeMessage} />
    <div className="report-meta-line"><span>{generatedAt ? `Report generated ${generatedAt}` : 'Preview not yet generated'}</span><span>{filtered.length} threat records currently shown</span></div>
    <section className="formal-summary"><h3>Report overview</h3><div className="summary-inline"><span>Threats in this view <b>{filtered.length}</b></span><span>Active threats <b>{active == null ? 'Unavailable' : active}</b></span><span>Alerts in this view <b>{filteredAlerts.length}</b></span><span>Unread alerts <b>{filteredAlerts.filter((record) => !record.read).length}</b></span></div><p className="report-note">{active == null ? 'Active threat status is not available because these records do not have a status.' : 'Active threats are records that are not marked resolved or complete.'}</p></section>
    <section className="formal-section"><div className="formal-section-head"><div><h3>Threats by category</h3><p>{reportSnapshot ? 'Counts are based on every record in the complete report.' : 'Counts are based on the records currently shown in the preview.'}</p></div></div><div className="formal-table-wrap"><table className="formal-table"><thead><tr><th>Category</th><th>Threats</th><th>Share</th></tr></thead><tbody>{Object.entries(counts).map(([name, count]) => <tr key={name}><td>{name}</td><td>{count}</td><td>{filtered.length ? `${Math.round((count / filtered.length) * 100)}%` : '—'}</td></tr>)}{!Object.keys(counts).length && <tr><td colSpan="3" className="report-table-empty">No threat records are available yet.</td></tr>}</tbody></table></div></section>
    <section className="formal-section"><div className="formal-section-head"><div><h3>Recent threat records</h3><p>Newest matching records by stored timestamp.</p></div></div><div className="formal-table-wrap"><table className="formal-table recent-threat-table"><thead><tr><th>Threat</th><th>Category</th><th>Source</th><th>Status</th><th>Severity</th><th>Observed</th></tr></thead><tbody>{filtered.slice().sort((left, right) => (reportRecordDate(right) || 0) - (reportRecordDate(left) || 0)).slice(0, 12).map((record) => <tr key={record.id}><td><b>{record.name}</b><small>{record.id}</small></td><td>{record.category}</td><td>{record.source}</td><td>{record.status}</td><td>{record.severity}</td><td>{record.date}</td></tr>)}{!filtered.length && <tr><td colSpan="6" className="report-table-empty">No threat records match the selected filters.</td></tr>}</tbody></table></div></section>
  </div>
}

function DemoReports() { const download = (type) => { if (type === 'csv') { const blob = new Blob(['Metric,Value\nTotal threats,1649\nMalware,524\nPhishing,387\nRansomware,96'], { type: 'text/csv' }); const url = URL.createObjectURL(blob); const a = document.createElement('a'); a.href = url; a.download = 'cyberguard-demo-report.csv'; a.click(); URL.revokeObjectURL(url) } else window.print() }; return <><PageIntro eyebrow="Analytics & exports" title="Reports"><span className="sample-label">DEMONSTRATION REPORT</span> No authenticated Firestore records are available. The metrics below are sample values for presentation only.</PageIntro><div className="report-stats"><div><span>Total detections</span><b>1,649</b><small>Sample</small></div><div><span>Avg. response time</span><b>14m 32s</b><small>Sample</small></div><div><span>High confidence</span><b>92.6%</b><small>Not evaluated</small></div><div><span>Blocked automatically</span><b>81.4%</b><small>Sample</small></div></div><div className="grid-two analytics"><ChartCard title="Daily detections" subtitle="Demonstration activity only"><ResponsiveContainer width="100%" height={270}><BarChart data={activity}><CartesianGrid stroke="#1d3048" vertical={false} /><XAxis dataKey="day" tick={{ fill: '#7589a3', fontSize: 11 }} axisLine={false} tickLine={false} /><YAxis tick={{ fill: '#7589a3', fontSize: 11 }} axisLine={false} tickLine={false} /><Tooltip contentStyle={{ background: '#101d30', border: '1px solid #28405d', borderRadius: 10 }} /><Bar dataKey="detected" fill="#43d9ff" radius={[5, 5, 0, 0]} /><Bar dataKey="blocked" fill="#8b7cff" radius={[5, 5, 0, 0]} /></BarChart></ResponsiveContainer></ChartCard><ChartCard title="Category distribution" subtitle="Demonstration reporting window"><div className="report-category-list">{distribution.map(d => <div key={d.name}><span><i style={{ background: d.color }} />{d.name}</span><b>{d.value}%</b><div className="progress"><i style={{ width: `${d.value * 2.2}%`, background: d.color }} /></div></div>)}</div></ChartCard></div><div className="button-group"><button className="outline-btn" onClick={() => download('csv')}><Download size={16} /> Download demo CSV</button><button className="primary-btn" onClick={() => download('pdf')}><Download size={16} /> Print demo report</button></div></> }
function LegacySettingsPage({ user }) {
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [accountMessage, setAccountMessage] = useState('')
  const [accountError, setAccountError] = useState('')
  const [accountBusy, setAccountBusy] = useState(false)
  const [passwordLinked, setPasswordLinked] = useState(hasPasswordProvider(user))
  const googleLinked = hasGoogleProvider(user)

  const handleLinkPassword = async (event) => {
    event.preventDefault()
    setAccountMessage('')
    setAccountError('')
    if (password.length < 6) {
      setAccountError('Choose a password with at least 6 characters.')
      return
    }
    if (password !== confirmPassword) {
      setAccountError('The password confirmation does not match.')
      return
    }

    setAccountBusy(true)
    try {
      await linkEmailPassword(user.email, password, user)
      setPasswordLinked(true)
      setPassword('')
      setConfirmPassword('')
      setAccountMessage('Email/Password authentication is now linked to this Google account. You can use either sign-in method with the same Firebase user.')
    } catch (authError) {
      setAccountError(getAuthErrorMessage(authError))
    } finally {
      setAccountBusy(false)
    }
  }

  const handlePasswordReset = async () => {
    setAccountMessage('')
    setAccountError('')
    setAccountBusy(true)
    try {
      await sendPasswordReset(user.email)
      setAccountMessage('If a password is configured for this email, Firebase sent a reset link. Check your inbox and spam folder.')
    } catch (authError) {
      setAccountError(getAuthErrorMessage(authError))
    } finally {
      setAccountBusy(false)
    }
  }

  return <><PageIntro eyebrow="Workspace configuration" title="Settings">Manage your local dashboard preferences and authentication methods. Firebase manages all credentials securely; CyberGuard never stores passwords.</PageIntro><div className="settings-grid"><div className="panel settings-card"><div className="panel-head"><div><h3>Profile settings</h3><p>How your analyst profile appears.</p></div><UserRound size={19} /></div><label>Display name<input defaultValue={user.displayName || user.email?.split('@')[0] || 'Analyst'} /></label><label>Email address<input value={user.email || ''} readOnly /></label><label>Project title<input defaultValue="Real-Time Automated Cyber Threat Classification and Emerging Threat Detection Framework" /></label><button className="primary-btn">Save profile</button></div><div className="panel settings-card account-card"><div className="panel-head"><div><h3>Authentication methods</h3><p>Provider status for the current Firebase account.</p></div><KeyRound size={19} /></div><div className="provider-badges"><span className={`provider-badge ${googleLinked ? 'linked' : ''}`}><i />Google {googleLinked ? 'linked' : 'not linked'}</span><span className={`provider-badge ${passwordLinked ? 'linked' : ''}`}><i />Email/Password {passwordLinked ? 'linked' : 'not linked'}</span></div><p className="account-help">Providers are linked to the same Firebase user ID, so linking a password does not create a duplicate account.</p>{accountError && <div className="settings-error"><AlertTriangle size={15} />{accountError}</div>}{accountMessage && <div className="settings-message"><CheckCircle2 size={15} />{accountMessage}</div>}{!passwordLinked ? <form onSubmit={handleLinkPassword} className="password-link-form"><PasswordInput label="New password" autoComplete="new-password" value={password} onChange={(event) => setPassword(event.target.value)} placeholder="At least 6 characters" /><PasswordInput label="Confirm password" autoComplete="new-password" value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)} placeholder="Repeat the password" /><button className="primary-btn" type="submit" disabled={accountBusy}>{accountBusy ? 'Linking...' : 'Set password and link account'}</button></form> : <div className="linked-state"><CheckCircle2 size={18} /><span><b>Email/Password is ready</b><small>You can sign in with {user.email} and the password you set.</small></span><button className="outline-btn" type="button" onClick={handlePasswordReset} disabled={accountBusy}>{accountBusy ? 'Sending...' : 'Send reset email'}</button></div>}</div><div className="panel settings-card"><div className="panel-head"><div><h3>Notification preferences</h3><p>Choose what reaches your alert inbox.</p></div><Bell size={19} /></div>{['Critical threat detections', 'Emerging threat predictions', 'Daily report summary', 'Data source health'].map((x, i) => <div className="toggle-row" key={x}><span><b>{x}</b><small>{i === 1 ? 'Sample predictions only' : 'Local dashboard notification'}</small></span><button className={`toggle ${i === 3 ? '' : 'on'}`}><i /></button></div>)}</div><div className="panel settings-card"><div className="panel-head"><div><h3>Dashboard preferences</h3><p>Adjust your workspace experience.</p></div><LayoutDashboard size={19} /></div><label>Default landing page<select defaultValue="Dashboard"><option>Dashboard</option><option>Live Threat Monitoring</option><option>Reports</option></select></label><label>Refresh interval<select defaultValue="30 seconds"><option>30 seconds</option><option>1 minute</option><option>5 minutes</option></select></label></div></div></>
}
function SettingsPageLegacy({ user }) {
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [passwordLinked, setPasswordLinked] = useState(hasPasswordProvider(user))
  const [displayName, setDisplayName] = useState(() => readStoredDisplayName(user))
  const { theme, setTheme, language, setLanguage, t } = useAppPreferences()
  const googleLinked = hasGoogleProvider(user)
  useEffect(() => {
    try {
      const stored = JSON.parse(window.localStorage.getItem(SETTINGS_STORAGE_KEY) || 'null') || {}
      window.localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify({ ...stored, displayName }))
      window.dispatchEvent(new CustomEvent('cyberguard:settings-updated', { detail: { displayName } }))
    } catch { /* Browser storage is optional. */ }
  }, [displayName])
  const linkPassword = async (event) => {
    event.preventDefault()
    setMessage(''); setError('')
    if (password.length < 6) return setError('Choose a password with at least 6 characters.')
    if (password !== confirmPassword) return setError('The password confirmation does not match.')
    setBusy(true)
    try { await linkEmailPassword(user.email, password, user); setPasswordLinked(true); setPassword(''); setConfirmPassword(''); setMessage('Email/Password authentication is now linked to this Firebase user.') } catch (authError) { setError(getAuthErrorMessage(authError)) } finally { setBusy(false) }
  }
  const resetPassword = async () => {
    setMessage(''); setError(''); setBusy(true)
    try { const resetEmail = await sendPasswordResetForCurrentUser(); setMessage(`Firebase accepted the password reset request for ${resetEmail}. Check your inbox and spam folder.`) } catch (authError) { setError(getAuthErrorMessage(authError)) } finally { setBusy(false) }
  }
  const handleSignOut = async () => { setError(''); setBusy(true); try { await logoutUser() } catch (authError) { setError(getAuthErrorMessage(authError)); setBusy(false) } }
  return <><PageIntro eyebrow="Workspace configuration" title="Settings">Manage your CyberGuard account securely.</PageIntro>{(message || error) && <div className={`firestore-notice ${error ? 'error' : 'live'}`}><Database size={16} /><span>{error || message}</span></div>}<div className="settings-grid"><section className="panel settings-card"><div className="panel-head"><div><h3>Account Settings</h3><p>Account access and sign-in details.</p></div><KeyRound size={19} /></div><label>Display name<input value={displayName} onChange={(event) => { setDisplayName(event.target.value); setMessage('') }} placeholder="Analyst" /></label><label>Email address<input value={user.email || 'Unavailable'} readOnly /></label><div className="provider-badges"><span className={`provider-badge ${googleLinked ? 'linked' : ''}`}><i />Google {googleLinked ? 'connected' : 'not connected'}</span><span className={`provider-badge ${passwordLinked ? 'linked' : ''}`}><i />Email &amp; Password {passwordLinked ? 'connected' : 'not connected'}</span></div>{!passwordLinked ? <form onSubmit={linkPassword} className="password-link-form"><PasswordInput label="New password" autoComplete="new-password" value={password} onChange={(event) => setPassword(event.target.value)} placeholder="At least 6 characters" /><PasswordInput label="Confirm password" autoComplete="new-password" value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)} placeholder="Repeat the password" /><button className="primary-btn" type="submit" disabled={busy}>{busy ? 'Linking...' : 'Set password and link account'}</button></form> : <div className="linked-state"><CheckCircle2 size={18} /><span><b>Email &amp; Password is ready</b><small>Reset your password whenever you need to.</small></span><button className="outline-btn" type="button" onClick={resetPassword} disabled={busy}>{busy ? 'Sending...' : 'Reset password'}</button></div>}<button className="outline-btn settings-signout" type="button" onClick={handleSignOut} disabled={busy}><LogOut size={15} />{busy ? 'Signing out...' : 'Sign out'}</button></section><section className="panel settings-card preferences-card"><div className="panel-head"><div><h3>{t('settings.preferences')}</h3><p>{language === 'ta' ? 'பயன்பாட்டின் பொதுவான விருப்பங்களை மாற்றவும்.' : 'Set how CyberGuard looks and reads.'}</p></div><Settings size={19} /></div><label>{t('settings.theme')}<select value={theme} onChange={(event) => setTheme(event.target.value)}><option value="light">{t('settings.light')}</option><option value="dark">{t('settings.dark')}</option></select></label><label>{t('settings.language')}<select value={language} onChange={(event) => setLanguage(event.target.value)}><option value="en">{t('settings.english')}</option><option value="ta">{t('settings.tamil')}</option></select></label></section></div></>
}

function SettingsPage({ user }) {
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [passwordLinked, setPasswordLinked] = useState(hasPasswordProvider(user))
  const [displayName, setDisplayName] = useState(() => readStoredDisplayName(user))
  const { theme, setTheme, language, setLanguage, t } = useAppPreferences()
  const googleLinked = hasGoogleProvider(user)

  useEffect(() => {
    try {
      const stored = JSON.parse(window.localStorage.getItem(SETTINGS_STORAGE_KEY) || 'null') || {}
      window.localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify({ ...stored, displayName }))
      window.dispatchEvent(new CustomEvent('cyberguard:settings-updated', { detail: { displayName } }))
    } catch { /* Browser storage is optional. */ }
  }, [displayName])

  const linkPassword = async (event) => {
    event.preventDefault()
    setMessage(''); setError('')
    if (password.length < 6) return setError('Choose a password with at least 6 characters.')
    if (password !== confirmPassword) return setError('The password confirmation does not match.')
    setBusy(true)
    try { await linkEmailPassword(user.email, password, user); setPasswordLinked(true); setPassword(''); setConfirmPassword(''); setMessage('Email/Password authentication is now linked to this Firebase user.') } catch (authError) { setError(getAuthErrorMessage(authError)) } finally { setBusy(false) }
  }
  const resetPassword = async () => {
    setMessage(''); setError(''); setBusy(true)
    try { const resetEmail = await sendPasswordResetForCurrentUser(); setMessage(`Firebase accepted the password reset request for ${resetEmail}. Check your inbox and spam folder.`) } catch (authError) { setError(getAuthErrorMessage(authError)) } finally { setBusy(false) }
  }
  const handleSignOut = async () => { setError(''); setBusy(true); try { await logoutUser() } catch (authError) { setError(getAuthErrorMessage(authError)); setBusy(false) } }
  const preferenceDescription = language === 'ta' ? 'பயன்பாட்டின் பொதுவான விருப்பங்களை மாற்றவும்.' : language === 'te' ? '\u0C38\u0C3F\u0C38\u0C4D\u0C1F\u0C2E\u0C4D \u0C2F\u0C4A\u0C15\u0C4D\u0C15 \u0C38\u0C46\u0C1F\u0C3F\u0C02\u0C17\u0C4D\u0C38\u0C4D\u0C28\u0C3F \u0C2E\u0C3E\u0C30\u0C4D\u0C2A\u0C41\u0C32\u0C41.' : 'Set how CyberGuard looks and reads.'

  return <><PageIntro eyebrow="Workspace configuration" title="Settings">Manage your CyberGuard account securely.</PageIntro>{(message || error) && <div className={`firestore-notice ${error ? 'error' : 'live'}`}><Database size={16} /><span>{error || message}</span></div>}<div className="settings-grid"><section className="panel settings-card"><div className="panel-head"><div><h3>Account Settings</h3><p>Account access and sign-in details.</p></div><KeyRound size={19} /></div><label>Display name<input value={displayName} onChange={(event) => { setDisplayName(event.target.value); setMessage('') }} placeholder="Analyst" /></label><label>Email address<input value={user.email || 'Unavailable'} readOnly /></label><div className="provider-badges"><span className={`provider-badge ${googleLinked ? 'linked' : ''}`}><i />Google {googleLinked ? 'connected' : 'not connected'}</span><span className={`provider-badge ${passwordLinked ? 'linked' : ''}`}><i />Email &amp; Password {passwordLinked ? 'connected' : 'not connected'}</span></div>{!passwordLinked ? <form onSubmit={linkPassword} className="password-link-form"><PasswordInput label="New password" autoComplete="new-password" value={password} onChange={(event) => setPassword(event.target.value)} placeholder="At least 6 characters" /><PasswordInput label="Confirm password" autoComplete="new-password" value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)} placeholder="Repeat the password" /><button className="primary-btn" type="submit" disabled={busy}>{busy ? 'Linking...' : 'Set password and link account'}</button></form> : <div className="linked-state"><CheckCircle2 size={18} /><span><b>Email &amp; Password is ready</b><small>Reset your password whenever you need to.</small></span><button className="outline-btn" type="button" onClick={resetPassword} disabled={busy}>{busy ? 'Sending...' : 'Reset password'}</button></div>}<button className="outline-btn settings-signout" type="button" onClick={handleSignOut} disabled={busy}><LogOut size={15} />{busy ? 'Signing out...' : 'Sign out'}</button></section><section className="panel settings-card preferences-card"><div className="panel-head"><div><h3>{t('settings.preferences')}</h3><p>{preferenceDescription}</p></div><Settings size={19} /></div><label>{t('settings.theme')}<select value={theme} onChange={(event) => setTheme(event.target.value)}><option value="light">{t('settings.light')}</option><option value="dark">{t('settings.dark')}</option></select></label><label>{t('settings.language')}<select value={language} onChange={(event) => setLanguage(event.target.value)}><option value="en">{t('settings.english')}</option><option value="ta">{t('settings.tamil')}</option><option value="te">{t('settings.telugu')}</option></select></label></section></div></>
}

function ThreatDetails() {
  const { id } = useParams()
  const { records, loading, error } = useRealtimeThreats()
  const [copied, setCopied] = useState(false)
  const [note, setNote] = useState('')
  const [noteSaving, setNoteSaving] = useState(false)
  const [noteMessage, setNoteMessage] = useState('')
  const [noteError, setNoteError] = useState('')
  const threat = records.map(normalizeThreatRecord).find((record) => record.id === id)
  useEffect(() => { setNote(threat?.analystNote || '') }, [threat?.id, threat?.analystNote])
  if (!threat && loading) return <><PageIntro eyebrow={`Threat record / ${id}`} title="Loading threat record">Waiting for the Firestore document snapshot.</PageIntro><FirestoreNotice kind="loading" message="Loading this threat from Firestore..." /></>
  if (!threat && error) return <><FirestoreNotice kind="error" message={error} /><SampleThreatDetails /></>
  if (!threat) return <SampleThreatDetails />
  const copyUrl = async () => { try { await navigator.clipboard.writeText(threat.malwareUrl); setCopied(true); setTimeout(() => setCopied(false), 1800) } catch { setCopied(false) } }
  const saveNote = async () => {
    setNoteMessage('')
    setNoteError('')
    if (!note.trim()) {
      setNoteError('Enter a note before saving.')
      return
    }
    setNoteSaving(true)
    try {
      const result = await saveThreatNote(threat.id, note)
      setNote(result.note || note.trim())
      setNoteMessage('Analyst note saved successfully.')
    } catch (saveError) {
      setNoteError(saveError.message || 'The note could not be saved.')
    } finally {
      setNoteSaving(false)
    }
  }
  return <><PageIntro eyebrow={`Firestore record / ${threat.id}`} title={threat.name} action={<NavLink className="outline-btn" to="/"><ChevronLeft size={16} /> Back to dashboard</NavLink>}>Full record view loaded from the authenticated threats collection.</PageIntro><div className="details-layout"><div className="panel detail-hero"><div className="modal-icon"><ShieldAlert size={24} /></div><Severity value={threat.severity} /><h2>{threat.name}</h2>{threat.malwareUrl ? <div className="threat-url"><span>Complete malware URL</span><div><code>{threat.malwareUrl}</code><button className="icon-btn" type="button" onClick={copyUrl} aria-label="Copy complete malware URL" title="Copy complete malware URL"><Copy size={15} /></button></div>{copied && <small>URL copied</small>}</div> : <p>{threat.summary}</p>}<div className="detail-grid"><span>Threat ID <b>{threat.id}</b></span><span>Category <b>{threat.category}</b></span><span>Source <b>{threat.source}</b></span><span>Detected <b>{threat.date}</b></span><span>Status <b>{threat.status}</b></span><span>Record source <b>Cloud Firestore</b></span></div></div><div className="panel"><div className="panel-head"><div><h3>Analyst notes</h3><p>Saved to this Firestore threat record.</p></div><FileText size={19} /></div>{noteError && <div className="firestore-notice error" role="alert"><AlertTriangle size={15} /><span>{noteError}</span></div>}{noteMessage && <div className="firestore-notice live" role="status"><CheckCircle2 size={15} /><span>{noteMessage}</span></div>}<textarea value={note} onChange={(event) => { setNote(event.target.value); setNoteMessage(''); setNoteError('') }} placeholder="Add an observation or response note..." maxLength="4000" disabled={noteSaving} /><button className="primary-btn" type="button" onClick={saveNote} disabled={noteSaving}>{noteSaving ? 'Saving note...' : 'Save note'}</button></div></div></>
}

function SampleThreatDetails() { const { id } = useParams(); const threat = sampleThreats.find(t => t.id === id) || sampleThreats[0]; return <><PageIntro eyebrow={`Threat record / ${threat.id}`} title={threat.name} action={<NavLink className="outline-btn" to="/"><ChevronLeft size={16} /> Back to dashboard</NavLink>}>Full record view for a sample detection. No external enrichment is requested or connected.</PageIntro><div className="details-layout"><div className="panel detail-hero"><div className="modal-icon"><ShieldAlert size={24} /></div><Severity value={threat.severity} /><h2>{threat.name}</h2><p>{threat.summary}</p><div className="detail-grid"><span>Threat ID <b>{threat.id}</b></span><span>Category <b>{threat.category}</b></span><span>Source <b>{threat.source}</b></span><span>Detected <b>{threat.date}</b></span><span>Status <b>{threat.status}</b></span><span>Model confidence <b>96.8%</b></span></div></div><div className="panel"><div className="panel-head"><div><h3>Analyst notes</h3><p>Local notes for the demonstration record.</p></div><FileText size={19} /></div><textarea placeholder="Add an observation or response note..." /><button className="primary-btn">Save note</button></div></div></> }
export default App

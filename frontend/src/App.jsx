import { useEffect, useRef, useState } from 'react'
import { BrowserRouter, NavLink, Route, Routes, useLocation, useNavigate, useParams } from 'react-router-dom'
import { AreaChart, Area, BarChart, Bar, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Activity, AlertTriangle, Bell, Bot, CheckCircle2, ChevronDown, ChevronLeft, ChevronRight, CircleHelp, Copy, Database, Download, Eye, EyeOff, FileBarChart, FileText, Filter, Globe2, KeyRound, LayoutDashboard, LogOut, Menu, Network, Search, Settings, Shield, ShieldAlert, Sparkles, UserRound, X, Zap } from 'lucide-react'
import { isFirebaseConfigured } from './firebase'
import { getAuthErrorMessage, hasGoogleProvider, hasPasswordProvider, linkEmailPassword, loginUser, logoutUser, registerUser, sendPasswordReset, signInWithGoogle, subscribeToAuthState } from './services/authService'
import { classifyThreat, getBackendHealth, ingestUrlhaus, markAlertRead } from './services/classificationService'
import { subscribeToAlerts, subscribeToThreats } from './services/firestoreService'
import './App.css'
import './header-controls.css'
import './password-fields.css'
import './firestore.css'
import './mobile-responsive.css'

const navItems = [
  { label: 'Dashboard', path: '/', icon: LayoutDashboard }, { label: 'Live Threat Monitoring', path: '/monitoring', icon: Activity },
  { label: 'Threat Classification', path: '/classification', icon: Shield }, { label: 'Emerging Threats', path: '/emerging', icon: Sparkles },
  { label: 'Alerts & Notifications', path: '/alerts', icon: Bell }, { label: 'Data Sources', path: '/sources', icon: Database },
  { label: 'Reports', path: '/reports', icon: FileBarChart }, { label: 'Settings', path: '/settings', icon: Settings },
]
const sampleThreats = [
  { id: 'CT-24918', name: 'SocGholish Loader', category: 'Malware', source: 'URLhaus', severity: 'Critical', date: 'Dec 04, 2026 · 10:42', status: 'Investigating', summary: 'Malicious JavaScript payload observed on a newly registered domain.' },
  { id: 'CT-24917', name: 'Credential Harvest Kit', category: 'Phishing', source: 'ThreatFox', severity: 'High', date: 'Dec 04, 2026 · 10:31', status: 'Contained', summary: 'A lookalike identity provider page targeting enterprise users.' },
  { id: 'CT-24916', name: 'LockBit Affiliate Pattern', category: 'Ransomware', source: 'Dataset', severity: 'Critical', date: 'Dec 04, 2026 · 09:56', status: 'Investigating', summary: 'Behavioral match for a known ransomware deployment sequence.' },
  { id: 'CT-24915', name: 'Mirai Variant 2026-A', category: 'Botnets', source: 'VirusTotal', severity: 'Medium', date: 'Dec 04, 2026 · 09:41', status: 'Monitoring', summary: 'IoT scanning activity with an uncommon command signature.' },
  { id: 'CT-24914', name: 'UDP Reflection Burst', category: 'DDoS', source: 'ThreatFox', severity: 'High', date: 'Dec 04, 2026 · 09:13', status: 'Contained', summary: 'Coordinated packet burst from 184 distributed source addresses.' },
  { id: 'CT-24913', name: 'Invoice Spam Cluster', category: 'Spam', source: 'Dataset', severity: 'Low', date: 'Dec 04, 2026 · 08:48', status: 'Resolved', summary: 'Repeated invoice-themed messages using the same sender infrastructure.' },
]
const demoThreats = sampleThreats.concat([{ id: 'CT-24912', name: 'PowerShell Beacon', category: 'Malware', source: 'Demo dataset', severity: 'High', date: 'Dec 04, 2026 · 08:12', status: 'Investigating', summary: 'Encoded script execution observed in a demonstration record.' }, { id: 'CT-24911', name: 'Fake Support Campaign', category: 'Phishing', source: 'Demo dataset', severity: 'Medium', date: 'Dec 04, 2026 · 07:48', status: 'Monitoring', summary: 'Social engineering campaign in a demonstration record.' }]).map((record) => ({ ...record, demoDate: '2026-12-04', isDemo: true }))
const activity = [{ day: 'Nov 28', detected: 154, blocked: 112 }, { day: 'Nov 29', detected: 198, blocked: 144 }, { day: 'Nov 30', detected: 176, blocked: 129 }, { day: 'Dec 01', detected: 238, blocked: 187 }, { day: 'Dec 02', detected: 211, blocked: 160 }, { day: 'Dec 03', detected: 284, blocked: 218 }, { day: 'Dec 04', detected: 326, blocked: 266 }]
const distribution = [{ name: 'Malware', value: 35, color: '#43d9ff' }, { name: 'Phishing', value: 25, color: '#8b7cff' }, { name: 'Botnets', value: 16, color: '#f6b75d' }, { name: 'DDoS', value: 12, color: '#ef6b82' }, { name: 'Other', value: 12, color: '#4d6585' }]
const categories = [{ name: 'DDoS', count: 182, description: 'Distributed traffic designed to overwhelm public-facing services.', icon: Network, tone: 'red' }, { name: 'Botnets', count: 246, description: 'Networks of compromised devices controlled by a threat actor.', icon: Bot, tone: 'amber' }, { name: 'Malware', count: 524, description: 'Malicious code identified through behavioral and signature analysis.', icon: ShieldAlert, tone: 'cyan' }, { name: 'Phishing', count: 387, description: 'Social engineering attempts that target identities and credentials.', icon: Globe2, tone: 'violet' }, { name: 'Spam', count: 214, description: 'Unsolicited campaigns used for delivery, fraud, or reconnaissance.', icon: FileText, tone: 'slate' }, { name: 'Ransomware', count: 96, description: 'Extortion activity involving encryption or data exfiltration.', icon: ShieldAlert, tone: 'pink' }]
const pageMeta = { '/': ['Dashboard overview', 'Workspace / Dashboard'], '/monitoring': ['Live threat monitoring', 'Workspace / Monitoring'], '/classification': ['Threat classification', 'Workspace / Classification'], '/emerging': ['Emerging threats', 'Workspace / Emerging threats'], '/alerts': ['Alerts & notifications', 'Workspace / Alerts'], '/sources': ['Data sources', 'Workspace / Sources'], '/reports': ['Reports & analytics', 'Workspace / Reports'], '/settings': ['Settings', 'Workspace / Settings'] }

function App() { return <BrowserRouter><AuthGate /></BrowserRouter> }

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
  return <div className="app-shell">{logoutError && <div className="logout-error"><AlertTriangle size={15} />{logoutError}</div>}<aside className={`sidebar ${collapsed ? 'collapsed' : ''} ${mobileOpen ? 'mobile-open' : ''}`}><div className="brand"><span className="brand-mark"><Shield size={20} /></span><span className="brand-copy">CYBER<span>GUARD</span></span><button className="icon-btn sidebar-close" onClick={() => setMobileOpen(false)}><X size={18} /></button></div><div className="sidebar-label">Command center</div><nav>{navItems.map(({ label, path, icon: Icon }) => <NavLink key={path} to={path} end={path === '/'} onClick={() => setMobileOpen(false)} className={({ isActive }) => isActive ? 'active' : ''}><Icon size={18} /><span>{label}</span>{label === 'Alerts & Notifications' && <i className="nav-count">4</i>}</NavLink>)}</nav><div className="sidebar-bottom"><div className="demo-note"><CircleHelp size={16} /><span><b>Firebase auth active</b><small>{user.email}</small></span></div><NavLink to="/settings"><Settings size={18} /><span>Workspace settings</span></NavLink><button className="logout" onClick={handleLogout}><LogOut size={18} /><span>Log out</span></button></div></aside><main className={`main ${collapsed ? 'sidebar-collapsed' : ''}`}><header className="topbar"><button className="icon-btn menu-toggle" onClick={() => setMobileOpen(true)}><Menu size={21} /></button><div className="crumb"><div className="eyebrow">CYBERGUARD</div><h1>{meta[0]}</h1><div className="breadcrumb">{meta[1]}</div></div><div className="top-actions"><div className="global-search"><Search size={17} /><input value={query} onChange={e => setQuery(e.target.value)} placeholder="Search threats, IDs..." /><kbd>⌘ K</kbd></div><button className="icon-btn notify" onClick={() => navigate('/alerts')} aria-label="Open alerts"><Bell size={19} /><i>4</i></button><div className="date-chip">Dec 04, 2026 <ChevronDown size={14} /></div><div className="profile"><span className="avatar">{initials}</span><span><b>{displayName}</b><small>{user.email}</small></span><ChevronDown size={15} /></div></div></header><div className="page-wrap"><Routes><Route path="/" element={<Dashboard query={query} />} /><Route path="/monitoring" element={<Monitoring query={query} />} /><Route path="/classification" element={<Classification />} /><Route path="/emerging" element={<Emerging />} /><Route path="/alerts" element={<Alerts query={query} />} /><Route path="/sources" element={<Sources />} /><Route path="/reports" element={<Reports />} /><Route path="/settings" element={<SettingsPage user={user} />} /><Route path="/threat/:id" element={<ThreatDetails />} /></Routes></div></main><button className="collapse-btn" onClick={() => setCollapsed(v => !v)} aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}>{collapsed ? <ChevronRight size={17} /> : <ChevronLeft size={17} />}</button></div>
}
function formatHeaderDate(value) {
  if (!value) return 'Select date'
  return new Date(`${value}T00:00:00`).toLocaleDateString('en-IN', { month: 'short', day: '2-digit', year: 'numeric' })
}

function todayInputValue() {
  const today = new Date()
  return `${today.getFullYear()}-${String(today.getMonth() + 1).padStart(2, '0')}-${String(today.getDate()).padStart(2, '0')}`
}

function asDate(value) {
  if (!value) return null
  const date = typeof value?.toDate === 'function' ? value.toDate() : value instanceof Date ? value : new Date(value)
  return Number.isNaN(date.getTime()) ? null : date
}

function recordDateKey(record, fields) {
  for (const field of fields) {
    const date = asDate(record[field])
    if (date) return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`
  }
  return null
}

function isRecordOnDate(record, selectedDate, fields) {
  return !selectedDate || recordDateKey(record, fields) === selectedDate
}

function Shell({ user }) {
  const [collapsed, setCollapsed] = useState(false)
  const [mobileOpen, setMobileOpen] = useState(false)
  const [query, setQuery] = useState('')
  const [dateOpen, setDateOpen] = useState(false)
  const [profileOpen, setProfileOpen] = useState(false)
  const [selectedDate, setSelectedDate] = useState('2026-12-04')
  const [logoutError, setLogoutError] = useState('')
  const location = useLocation()
  const navigate = useNavigate()
  const meta = pageMeta[location.pathname] || ['Threat details', 'Workspace / Threat details']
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
  const displayName = user.displayName || user.email?.split('@')[0] || 'Analyst'
  const initials = displayName.split(/\s+/).map((part) => part[0]).join('').slice(0, 2).toUpperCase()
  const { records: shellAlerts } = useRealtimeAlerts()
  const unreadAlertCount = shellAlerts.filter((alert) => !alert.read).length
  useEffect(() => {
    document.querySelectorAll('.nav-count, .notify i').forEach((element) => { element.textContent = unreadAlertCount ? String(unreadAlertCount) : '' })
  }, [unreadAlertCount])

  return <div className="app-shell">{logoutError && <div className="logout-error"><AlertTriangle size={15} />{logoutError}</div>}<aside ref={sidebarRef} className={`sidebar ${collapsed ? 'collapsed' : ''} ${mobileOpen ? 'mobile-open' : ''}`}><div className="brand"><span className="brand-mark"><Shield size={20} /></span><span className="brand-copy">CYBER<span>GUARD</span></span></div><div className="sidebar-label">Command center</div><nav>{navItems.map(({ label, path, icon: Icon }) => <NavLink key={path} to={path} end={path === '/'} onClick={() => setMobileOpen(false)} className={({ isActive }) => isActive ? 'active' : ''}><Icon size={18} /><span>{label}</span>{label === 'Alerts & Notifications' && <i className="nav-count">4</i>}</NavLink>)}</nav><div className="sidebar-bottom"><div className="demo-note"><CircleHelp size={16} /><span><b>Firebase auth active</b><small>{user.email}</small></span></div><button className="logout" onClick={handleLogout}><LogOut size={18} /><span>Log out</span></button></div></aside>{mobileOpen && <button className="sidebar-backdrop" aria-label="Close sidebar" onClick={() => setMobileOpen(false)} />}
    <main className={`main ${collapsed ? 'sidebar-collapsed' : ''}`}><header className="topbar"><button className="icon-btn menu-toggle" onClick={toggleNavigation} aria-label={window.matchMedia('(max-width: 850px)').matches ? (mobileOpen ? 'Close navigation' : 'Open navigation') : (collapsed ? 'Expand sidebar' : 'Collapse sidebar')} aria-expanded={window.matchMedia('(max-width: 850px)').matches ? mobileOpen : !collapsed}><Menu size={21} /></button><div className="crumb"><div className="eyebrow">CYBERGUARD</div><h1>{meta[0]}</h1><div className="breadcrumb">{meta[1]}</div></div><div className="top-actions"><div className="global-search"><Search size={17} /><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search threats, IDs..." /><kbd>⌘ K</kbd></div><button className="icon-btn notify" onClick={() => navigate('/alerts')} aria-label="Open alerts"><Bell size={19} /><i>4</i></button><div className="header-menu date-menu" ref={dateRef}><button className="date-chip date-trigger" type="button" onClick={() => { setDateOpen((current) => !current); setProfileOpen(false) }} aria-haspopup="dialog" aria-expanded={dateOpen}>{formatHeaderDate(selectedDate)} <ChevronDown size={14} /></button>{dateOpen && <div className="header-dropdown date-dropdown" role="dialog" aria-label="Date filter"><div className="dropdown-eyebrow">WORKSPACE DATE FILTER</div><h3>Select a date</h3><p>This changes the date shown in the workspace header only.</p><input type="date" value={selectedDate} onChange={(event) => setSelectedDate(event.target.value)} aria-label="Select workspace date" /><button className="text-action" type="button" onClick={() => { setSelectedDate(''); setDateOpen(false) }}>Clear date</button></div>}</div><div className="header-menu profile-menu" ref={profileRef}><button className="profile profile-trigger" type="button" onClick={() => { setProfileOpen((current) => !current); setDateOpen(false) }} aria-haspopup="menu" aria-expanded={profileOpen}><span className="avatar">{initials}</span><span><b>{displayName}</b><small>{user.email}</small></span><ChevronDown size={15} /></button>{profileOpen && <div className="header-dropdown profile-dropdown" role="menu"><div className="profile-dropdown-head"><span className="avatar">{initials}</span><div><b>{displayName}</b><small>{user.email}</small></div></div><div className="profile-account"><span>Account information</span><small>Firebase user ID: {user.uid}</small></div><NavLink to="/settings" onClick={() => setProfileOpen(false)}><Settings size={15} />Workspace settings</NavLink><button type="button" onClick={handleLogout}><LogOut size={15} />Logout</button></div>}</div></div></header><div className="page-wrap"><Routes><Route path="/" element={<Dashboard query={query} />} /><Route path="/monitoring" element={<Monitoring query={query} />} /><Route path="/classification" element={<Classification />} /><Route path="/emerging" element={<Emerging />} /><Route path="/alerts" element={<Alerts query={query} />} /><Route path="/sources" element={<Sources />} /><Route path="/reports" element={<Reports />} /><Route path="/settings" element={<SettingsPage user={user} />} /><Route path="/threat/:id" element={<ThreatDetails />} /></Routes></div></main></div>
}

function PageIntro({ eyebrow, title, children, action }) { return <div className="page-intro"><div><div className="eyebrow">{eyebrow}</div><h2>{title}</h2><p>{children}</p></div>{action}</div> }
function StatCard({ icon: Icon, label, value, change, caption = 'vs last 7 days', tone }) { return <div className="stat-card"><div className={`stat-icon ${tone}`}><Icon size={19} /></div><div className="stat-copy"><span>{label}</span><strong>{value}</strong><small className={change.startsWith('-') ? 'down' : ''}>{change} <em>{caption}</em></small></div><div className="sparkline"><span style={{ height: '32%' }} /><span style={{ height: '45%' }} /><span style={{ height: '39%' }} /><span style={{ height: '66%' }} /><span style={{ height: '54%' }} /><span style={{ height: '81%' }} /><span style={{ height: '73%' }} /></div></div> }
function ChartCard({ title, subtitle, children, legend }) { return <div className="panel chart-card"><div className="panel-head"><div><h3>{title}</h3><p>{subtitle}</p></div>{legend && <div className="chart-legend"><span><i className="cyan-dot" />Detected</span><span><i className="violet-dot" />Blocked</span></div>}</div>{children}</div> }
function Severity({ value }) { return <span className={`severity ${value.toLowerCase()}`}><i />{value}</span> }
function useFirestoreRecords(subscribe) {
  const [state, setState] = useState({ records: [], loading: isFirebaseConfigured, error: '' })

  useEffect(() => {
    if (!isFirebaseConfigured) return undefined

    let unsubscribe
    let active = true
    try {
      unsubscribe = subscribe((records) => { if (active) setState({ records, loading: false, error: '' }) }, (error) => { if (active) setState({ records: [], loading: false, error: getFirestoreErrorMessage(error) }) })
    } catch (error) {
      queueMicrotask(() => { if (active) setState({ records: [], loading: false, error: getFirestoreErrorMessage(error) }) })
    }

    return () => { active = false; unsubscribe?.() }
  }, [subscribe])

  return state
}

function useRealtimeThreats() { return useFirestoreRecords(subscribeToThreats) }
function useRealtimeAlerts() { return useFirestoreRecords(subscribeToAlerts) }

function useThreatDataSource() {
  const { records, loading, error } = useRealtimeThreats()
  const isDemo = !loading && !error && records.length === 0
  const dataset = isDemo ? demoThreats : records.map(normalizeThreatRecord)
  return { records: dataset, loading, error, isDemo }
}

function filterThreatDataset(records, selectedDate, isDemo) {
  if (!selectedDate) return records
  return records.filter((record) => isDemo ? record.demoDate === selectedDate : isRecordOnDate(record, selectedDate, ['detectionDate', 'detectedAt', 'createdAt', 'updatedAt']))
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
  const category = record.category || 'Unclassified'
  const source = record.source || 'Firestore'
  const urlhausUrl = source === 'URLhaus' ? record.malwareUrl : ''
  const urlhausHost = urlhausUrl ? getUrlHostname(urlhausUrl) : ''
  return { ...record, name: record.name || record.threatName || urlhausHost || record.malwareUrl || record.host || `URLhaus record ${record.externalId || record.id}`, category, source, severity: record.severity || 'Unknown', malwareUrlDisplay: urlhausUrl ? shortenThreatUrl(urlhausUrl) : '', date: formatFirestoreDate(record.detectionDate || record.detectedAt || record.createdAt || record.updatedAt), status: record.status || 'New', summary: record.summary || record.description || 'No description provided.', isFirestore: true, isEmerging: Boolean(record.isEmerging) || category.toLowerCase() === 'emerging threats' }
}

function normalizeAlertRecord(record) { return { ...record, title: record.title || 'Untitled Firestore alert', detail: record.detail || record.description || 'No alert details provided.', priority: record.priority || 'Low', time: formatFirestoreDate(record.createdAt || record.updatedAt), read: Boolean(record.read), isFirestore: true } }

function getFirestoreDistribution(records) {
  const total = records.length || 1
  const counts = records.reduce((result, record) => { const name = record.category || 'Other'; result[name] = (result[name] || 0) + 1; return result }, {})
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
  if (loading) return <><PageIntro eyebrow="Operational overview" title="Good morning, Alex">Connecting to the authenticated Firestore workspace.</PageIntro><FirestoreNotice kind="loading" message="Waiting for the threats collection snapshot..." /></>
  if (error) return <><FirestoreNotice kind="error" message={error} /><LiveDashboard query={query} records={[]} /></>
  return <>{isDemo && <DemoDataNotice />}<LiveDashboard query={query} records={records} isDemo={isDemo} /></>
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

function LiveDashboard({ query, records, isDemo = false }) {
  const [cat, setCat] = useState('All categories')
  const [severity, setSeverity] = useState('All severities')
  const [selected, setSelected] = useState(null)
  const distributionData = getFirestoreDistribution(records)
  const filtered = records.filter((record) => (!query || Object.values(record).join(' ').toLowerCase().includes(query.toLowerCase())) && (cat === 'All categories' || record.category === cat) && (severity === 'All severities' || record.severity === severity))
  const countCategory = (name) => records.filter((record) => record.category.toLowerCase() === name.toLowerCase()).length
  const emergingCount = records.filter((record) => record.isEmerging).length
  const chartData = buildThreatActivity(records, isDemo)
  return <><PageIntro eyebrow="Operational overview" title="Good morning, Alex" action={<div className="dashboard-actions"><SnapshotExportButton rows={filtered} records={records} /><span className="live-chip"><span />Realtime sync active</span></div>}>Monitor authenticated Firestore threat records and response posture across your CyberGuard workspace.</PageIntro><FirestoreNotice kind="live" message={`${records.length} threat record${records.length === 1 ? '' : 's'} loaded from the threats collection. Statistics below use Firestore data only.`} /><div className="stats-grid"><StatCard icon={ShieldAlert} label="Total threats detected" value={records.length} change="Live" caption="Firestore total" tone="cyan" /><StatCard icon={Shield} label="Malware detected" value={countCategory('Malware')} change="Live" caption="Firestore count" tone="violet" /><StatCard icon={Globe2} label="Phishing detected" value={countCategory('Phishing')} change="Live" caption="Firestore count" tone="amber" /><StatCard icon={Zap} label="Ransomware detected" value={countCategory('Ransomware')} change="Live" caption="Firestore count" tone="red" /><StatCard icon={Sparkles} label="Emerging threats" value={emergingCount} change="Live" caption="Firestore count" tone="pink" /></div><div className="grid-two analytics"><ChartCard title="Threat activity" subtitle="Records currently in Firestore" legend><ResponsiveContainer width="100%" height={260}><BarChart data={chartData}><CartesianGrid stroke="#1d3048" vertical={false} /><XAxis dataKey="day" tick={{ fill: '#7589a3', fontSize: 11 }} axisLine={false} tickLine={false} /><YAxis tick={{ fill: '#7589a3', fontSize: 11 }} axisLine={false} tickLine={false} /><Tooltip contentStyle={{ background: '#101d30', border: '1px solid #28405d', borderRadius: 10 }} /><Bar dataKey="detected" fill="#43d9ff" radius={[5, 5, 0, 0]} /><Bar dataKey="blocked" fill="#8b7cff" radius={[5, 5, 0, 0]} /></BarChart></ResponsiveContainer></ChartCard><ChartCard title="Threat distribution" subtitle="Category share from Firestore"><div className="donut-wrap"><ResponsiveContainer width="52%" height={220}><PieChart><Pie data={distributionData} innerRadius={66} outerRadius={90} paddingAngle={3} dataKey="value" stroke="none">{distributionData.map((item) => <Cell key={item.name} fill={item.color} />)}</Pie><Tooltip contentStyle={{ background: '#101d30', border: '1px solid #28405d', borderRadius: 10 }} /></PieChart></ResponsiveContainer><div className="donut-center"><b>{records.length}</b><span>records</span></div><div className="legend-list">{distributionData.map((item) => <div key={item.name}><i style={{ background: item.color }} />{item.name}<b>{item.value}%</b></div>)}</div></div></ChartCard></div><div className="section-head"><div><h3>Recent threat detections</h3><p>Realtime records from the authenticated threats collection.</p></div><NavLink className="text-link" to="/monitoring">View live feed <ChevronRight size={15} /></NavLink></div><div className="filters"><div className="table-search"><Search size={16} /><input value={query} readOnly placeholder="Search threats..." /></div><select value={cat} onChange={(event) => setCat(event.target.value)}><option>All categories</option>{categories.map((category) => <option key={category.name}>{category.name}</option>)}</select><select value={severity} onChange={(event) => setSeverity(event.target.value)}><option>All severities</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select><button className="filter-btn"><Filter size={15} /> Filters</button></div><ThreatTable rows={filtered} onSelect={setSelected} />{selected && <ThreatModal threat={selected} close={() => setSelected(null)} isFirestoreRecord />}</>
}

function SampleDashboard({ query }) {
  const [cat, setCat] = useState('All categories'); const [severity, setSeverity] = useState('All severities'); const [selected, setSelected] = useState(null); const filtered = sampleThreats.filter(t => (!query || Object.values(t).join(' ').toLowerCase().includes(query.toLowerCase())) && (cat === 'All categories' || t.category === cat) && (severity === 'All severities' || t.severity === severity))
  return <><PageIntro eyebrow="Operational overview" title="Good morning, Alex" action={<SnapshotExportButton rows={filtered} demo />}>Monitor activity, classifications, and response posture across your threat intelligence workspace.</PageIntro><div className="demo-banner"><Sparkles size={16} /><span><b>Demonstration workspace</b> All metrics and records shown here are realistic sample data for your IEEE project presentation.</span></div><div className="stats-grid"><StatCard icon={ShieldAlert} label="Total threats detected" value="1,649" change="+12.8%" tone="cyan" /><StatCard icon={Shield} label="Malware detected" value="524" change="+8.4%" tone="violet" /><StatCard icon={Globe2} label="Phishing detected" value="387" change="+16.2%" tone="amber" /><StatCard icon={Zap} label="Ransomware detected" value="96" change="-4.6%" tone="red" /><StatCard icon={Sparkles} label="Emerging threats" value="23" change="+22.1%" tone="pink" /></div><div className="grid-two analytics"><ChartCard title="Threat activity" subtitle="Detected vs blocked over the last 7 days" legend><ResponsiveContainer width="100%" height={260}><AreaChart data={activity}><defs><linearGradient id="detected" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#43d9ff" stopOpacity=".25" /><stop offset="100%" stopColor="#43d9ff" stopOpacity="0" /></linearGradient></defs><CartesianGrid stroke="#1d3048" vertical={false} /><XAxis dataKey="day" tick={{ fill: '#7589a3', fontSize: 11 }} axisLine={false} tickLine={false} /><YAxis tick={{ fill: '#7589a3', fontSize: 11 }} axisLine={false} tickLine={false} /><Tooltip contentStyle={{ background: '#101d30', border: '1px solid #28405d', borderRadius: 10, color: '#e8f1fc' }} /><Area type="monotone" dataKey="detected" stroke="#43d9ff" strokeWidth={2.5} fill="url(#detected)" /><Area type="monotone" dataKey="blocked" stroke="#8b7cff" strokeWidth={2} fill="none" /></AreaChart></ResponsiveContainer></ChartCard><ChartCard title="Threat distribution" subtitle="Share of classified detections"><div className="donut-wrap"><ResponsiveContainer width="52%" height={220}><PieChart><Pie data={distribution} innerRadius={66} outerRadius={90} paddingAngle={3} dataKey="value" stroke="none">{distribution.map(d => <Cell key={d.name} fill={d.color} />)}</Pie><Tooltip contentStyle={{ background: '#101d30', border: '1px solid #28405d', borderRadius: 10 }} /></PieChart></ResponsiveContainer><div className="donut-center"><b>1,649</b><span>total</span></div><div className="legend-list">{distribution.map(d => <div key={d.name}><i style={{ background: d.color }} />{d.name}<b>{d.value}%</b></div>)}</div></div></ChartCard></div><div className="section-head"><div><h3>Recent threat detections</h3><p>Latest classified activity from connected demonstration sources.</p></div><NavLink className="text-link" to="/monitoring">View live feed <ChevronRight size={15} /></NavLink></div><div className="filters"><div className="table-search"><Search size={16} /><input value={query} readOnly placeholder="Search threats..." /></div><select value={cat} onChange={e => setCat(e.target.value)}><option>All categories</option>{categories.map(c => <option key={c.name}>{c.name}</option>)}</select><select value={severity} onChange={e => setSeverity(e.target.value)}><option>All severities</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select><button className="filter-btn"><Filter size={15} /> Filters</button></div><ThreatTable rows={filtered} onSelect={setSelected} />{selected && <ThreatModal threat={selected} close={() => setSelected(null)} />}</>
}
function ThreatTable({ rows, onSelect }) { return <div className="panel table-panel"><div className="table-wrap"><table><thead><tr><th>Threat ID</th><th>Threat name</th><th>Category</th><th>Source</th><th>Severity</th><th>Detection date</th><th>Status</th><th /></tr></thead><tbody>{rows.length ? rows.map(t => <tr key={t.id}><td className="mono">{t.id}</td><td><b>{t.name}</b></td><td><span className="category-label">{t.category}</span></td><td>{t.source}</td><td><Severity value={t.severity} /></td><td className="muted">{t.date}</td><td><span className={`status ${t.status.toLowerCase()}`}>{t.status}</span></td><td><button className="view-btn" onClick={() => onSelect(t)}>View <ChevronRight size={14} /></button></td></tr>) : <tr><td colSpan="8" className="empty">No threats match your filters.</td></tr>}</tbody></table></div></div> }
function ThreatModal({ threat, close, isFirestoreRecord = false }) {
  const navigate = useNavigate()

  return <div className="modal-backdrop" onClick={close}><div className="modal" onClick={(event) => event.stopPropagation()}><button className="modal-close" onClick={close}><X size={18} /></button><div className="modal-icon"><ShieldAlert size={22} /></div><div className="eyebrow">{isFirestoreRecord ? 'FIRESTORE RECORD' : 'SAMPLE RECORD'} / {threat.id}</div><h2>{threat.name}</h2><p>{threat.summary}</p><div className="detail-grid"><span>Category <b>{threat.category}</b></span><span>Severity <b><Severity value={threat.severity} /></b></span><span>Source <b>{threat.source}</b></span><span>Status <b>{threat.status}</b></span></div>{isFirestoreRecord && <div className="modal-update"><label>Current status<select value={threat.status} disabled aria-label="Current status"><option>{threat.status}</option></select></label><small>Threat updates are managed by the trusted Flask backend.</small></div>}<button className="primary-btn" onClick={() => { close(); navigate(`/threat/${threat.id}`) }}>Open full details <ChevronRight size={16} /></button></div></div>
}
function Monitoring({ query }) {
  const [severity, setSeverity] = useState('All severities')
  const [category, setCategory] = useState('All categories')
  const [monitoringDate, setMonitoringDate] = useState('')
  const { records, loading, error, isDemo } = useThreatDataSource()
  if (loading) return <><PageIntro eyebrow="Continuous collection" title="Live threat monitoring">Connecting to the authenticated Firestore workspace.</PageIntro><FirestoreNotice kind="loading" message="Waiting for the threats collection snapshot..." /></>
  if (error) return <><PageIntro eyebrow="Continuous collection" title="Live threat monitoring">Unable to read the authenticated Firestore threats collection.</PageIntro><FirestoreNotice kind="error" message={error} /></>
  const availableDates = [...new Set(records.map((record) => isDemo ? record.demoDate : recordDateKey(record, ['detectionDate', 'detectedAt', 'createdAt', 'updatedAt'])).filter(Boolean))].sort().reverse()
  const filtered = filterThreatDataset(records, monitoringDate, isDemo)
  return <>{isDemo && <DemoDataNotice />}<PageIntro eyebrow="Continuous collection" title="Live threat monitoring" action={isDemo ? <span className="sample-label">DEMO DATA</span> : <span className="live-chip"><span />Realtime sync active</span>}>{isDemo ? 'Local demonstration records are shown because Firestore is empty.' : 'Realtime records from the authenticated Firestore threats collection.'}</PageIntro><FirestoreNotice kind={isDemo ? 'empty' : 'live'} message={isDemo ? `${filtered.length} demonstration threat record${filtered.length === 1 ? '' : 's'} match the monitoring filter (${records.length} loaded before date filtering).` : `${filtered.length} threat record${filtered.length === 1 ? '' : 's'} match the monitoring filter (${records.length} loaded before date filtering).`} /><MonitoringFeed query={query} category={category} setCategory={setCategory} severity={severity} setSeverity={setSeverity} monitoringDate={monitoringDate} setMonitoringDate={setMonitoringDate} availableDates={availableDates} rows={filtered} demo={isDemo} /></>
}

function MonitoringFeed({ query, category, setCategory, severity, setSeverity, monitoringDate, setMonitoringDate, availableDates, rows, demo = false }) {
  const visible = rows.filter((threat) => (!query || Object.values(threat).join(' ').toLowerCase().includes(query.toLowerCase())) && (category === 'All categories' || threat.category === category) && (severity === 'All severities' || threat.severity === severity))
  return <><div className="filters"><div className="table-search"><Search size={16} /><input value={query} readOnly placeholder="Search live feed..." /></div><select value={monitoringDate} onChange={(event) => setMonitoringDate(event.target.value)} aria-label="Monitoring date filter"><option value="">All dates</option>{availableDates.map((date) => <option key={date} value={date}>{formatHeaderDate(date)}</option>)}</select><select value={category} onChange={(event) => setCategory(event.target.value)} aria-label="Monitoring category filter"><option>All categories</option>{categories.map((item) => <option key={item.name}>{item.name}</option>)}</select><select value={severity} onChange={(event) => setSeverity(event.target.value)}><option>All severities</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select></div><div className="feed-list">{visible.length ? visible.map((threat) => <div className="feed-item" key={threat.id}><div className={`feed-severity ${threat.severity.toLowerCase()}`} /><div className="feed-main"><div className="feed-top"><span className="mono">{threat.id}</span><Severity value={threat.severity} /><span className="feed-time">{threat.date}</span></div><h3>{threat.name}</h3><p className={threat.malwareUrlDisplay ? 'feed-url' : ''} title={threat.malwareUrl || undefined}>{threat.malwareUrlDisplay || threat.summary}</p><div className="feed-meta"><span><Database size={13} /> {threat.source}</span><span><Shield size={13} /> {threat.category}</span><span className={`status ${threat.status.toLowerCase()}`}>{threat.status}</span>{demo && <span className="sample-label">Sample</span>}</div></div><ChevronRight size={18} /></div>) : <div className="panel empty">No monitoring records match the current filter.</div>}</div></>
}
function Classification() {
  const [text, setText] = useState('')
  const [source, setSource] = useState('CyberGuard dashboard')
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [health, setHealth] = useState({ loading: true, data: null, error: '' })

  useEffect(() => {
    let active = true
    getBackendHealth()
      .then((data) => active && setHealth({ loading: false, data, error: '' }))
      .catch((healthError) => active && setHealth({ loading: false, data: null, error: healthError.message }))
    return () => { active = false }
  }, [])

  const submit = async (event) => {
    event.preventDefault()
    setError('')
    setResult(null)
    setBusy(true)
    try {
      setResult(await classifyThreat(text, source))
    } catch (classificationError) {
      setError(classificationError.message)
    } finally {
      setBusy(false)
    }
  }

  const modelStatus = health.data?.ml_model?.status
  return <>
    <PageIntro eyebrow="ML classification engine" title="Threat classification">The six intended categories remain visible, but predictions are only enabled when a validated model artifact is available. Valid labelled datasets are still required before training. No fallback or keyword-based labels are used.</PageIntro>
    {health.loading && <FirestoreNotice kind="loading" message="Checking backend and model readiness..." />}
    {health.error && <FirestoreNotice kind="error" message={`Backend health check failed: ${health.error}`} />}
    {health.data && <div className={`demo-banner ${modelStatus === 'available' ? '' : 'warning'}`}><Database size={16} /><span><b>{modelStatus === 'available' ? 'Model available' : 'Classification unavailable'}</b> {health.data.ml_model.message} Firebase Admin status: {health.data.firebase_admin.status}.</span></div>}
    <div className="panel classification-console">
      <div className="panel-head"><div><h3>Classify a cybersecurity report</h3><p>Requires Firebase sign-in and a validated backend model. Submissions are saved only after a valid prediction.</p></div><Shield size={19} /></div>
      {error && <div className="firestore-notice error"><AlertTriangle size={16} /><span><b>Classification failed</b> {error}</span></div>}
      {result && <div className="firestore-notice live"><CheckCircle2 size={16} /><span><b>{result.category}</b> classified and saved to Firestore ({result.stored ? 'new record' : 'duplicate record'}).</span></div>}
      <form onSubmit={submit} className="classification-form">
        <label>Report text<textarea value={text} onChange={(event) => setText(event.target.value)} placeholder="Paste a cybersecurity report, alert, or email text..." rows="7" required /></label>
        <label>Source<input value={source} onChange={(event) => setSource(event.target.value)} maxLength="120" required /></label>
        <button className="primary-btn" type="submit" disabled={busy || modelStatus !== 'available'}>{busy ? 'Classifying...' : modelStatus === 'available' ? 'Classify and save' : 'Model not ready'}</button>
      </form>
    </div>
    <div className="section-head"><div><h3>Six-category taxonomy</h3><p>Counts below are demonstration taxonomy metadata, not model evaluation results.</p></div></div>
    <div className="category-grid">{categories.map(c => { const Icon = c.icon; return <div className="category-card" key={c.name}><div className={`category-icon ${c.tone}`}><Icon size={21} /></div><div className="category-card-head"><h3>{c.name}</h3><span>Taxonomy</span></div><p>{c.description}</p><div className="category-foot"><span>Model status</span><b>Not trained</b><small>Taxonomy only; no evaluation or prediction is available.</small></div></div> })}</div>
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

function Emerging() {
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

function DemoEmerging({ error }) {
  const trend = [{ day: 'Mon', discussions: 34, baseline: 28 }, { day: 'Tue', discussions: 41, baseline: 30 }, { day: 'Wed', discussions: 38, baseline: 29 }, { day: 'Thu', discussions: 62, baseline: 31 }, { day: 'Fri', discussions: 74, baseline: 33 }, { day: 'Sat', discussions: 89, baseline: 34 }, { day: 'Sun', discussions: 104, baseline: 35 }]
  return <><PageIntro eyebrow="Early warning system" title="Emerging threats"><span className="sample-label">SAMPLE PREDICTIONS</span> No Firestore threat records are available, so this page is showing demonstration signals only.</PageIntro>{error && <FirestoreNotice kind="error" message={error} />}<div className="demo-banner warning"><AlertTriangle size={16} /><span><b>Important:</b> These are sample predictions for demonstration only. Validate signals with trusted intelligence before taking action.</span></div><div className="grid-two analytics"><ChartCard title="Discussion velocity" subtitle="Demonstration activity compared with a demonstration baseline"><ResponsiveContainer width="100%" height={260}><AreaChart data={trend}><CartesianGrid stroke="#1d3048" vertical={false} /><XAxis dataKey="day" tick={{ fill: '#7589a3', fontSize: 11 }} axisLine={false} tickLine={false} /><YAxis tick={{ fill: '#7589a3', fontSize: 11 }} axisLine={false} tickLine={false} /><Tooltip contentStyle={{ background: '#101d30', border: '1px solid #28405d', borderRadius: 10 }} /><Area type="monotone" dataKey="discussions" stroke="#f6b75d" fill="#f6b75d" fillOpacity=".12" /><Area type="monotone" dataKey="baseline" stroke="#647991" strokeDasharray="4 4" fill="none" /></AreaChart></ResponsiveContainer></ChartCard><ChartCard title="Activity by topic" subtitle="Demonstration topics only"><ResponsiveContainer width="100%" height={260}><BarChart layout="vertical" data={[{ name: 'AI prompt injection', value: 86 }, { name: 'Edge router exploit', value: 72 }, { name: 'Cloud token theft', value: 58 }, { name: 'IoT firmware', value: 43 }]}><CartesianGrid stroke="#1d3048" horizontal={false} /><XAxis type="number" tick={{ fill: '#7589a3', fontSize: 11 }} axisLine={false} tickLine={false} /><YAxis dataKey="name" type="category" tick={{ fill: '#aabbd0', fontSize: 11 }} width={110} axisLine={false} tickLine={false} /><Bar dataKey="value" fill="#8b7cff" radius={[0, 5, 5, 0]} /></BarChart></ResponsiveContainer></ChartCard></div><div className="section-head"><div><h3>Potential emerging signals</h3><p>Demonstration content only; no real-time threat intelligence is connected.</p></div></div></>
}
function EmptyEmerging({ error }) { return <><PageIntro eyebrow="Early warning system" title="Emerging threats"><span className="sample-label">NO OBSERVATIONAL DATA</span> This page uses authenticated Firestore threat records only. No records are available for trend analysis.</PageIntro><FirestoreNotice kind={error ? 'error' : 'empty'} message={error || 'No Firestore threat records are available.'} /><div className="panel empty">Trend charts, category counts and newly observed indicators will appear after real Firestore threat records are available.</div></> }
function Alerts({ query }) {
  const { records, loading, error } = useRealtimeAlerts()
  if (loading) return <><PageIntro eyebrow="Response center" title="Alerts & notifications">Connecting to the authenticated Firestore workspace.</PageIntro><FirestoreNotice kind="loading" message="Waiting for the alerts collection snapshot..." /></>
  if (records.length) return <LiveAlerts query={query} records={records.map(normalizeAlertRecord)} />
  return <><FirestoreNotice kind={error ? 'error' : 'empty'} message={error || 'No alert records exist in the authenticated Firestore alerts collection yet.'} /><EmptyAlerts /></>
}

function EmptyAlerts() { return <><PageIntro eyebrow="Response center" title="Alerts & notifications">No Firestore alert records are available. Alerts are generated by trusted backend ingestion and classification workflows.</PageIntro><div className="panel empty">No Firestore alerts are available.</div></> }

function LiveAlerts({ query, records }) {
  const [busyId, setBusyId] = useState('')
  const [actionError, setActionError] = useState('')
  const visible = records.filter((alert) => !query || `${alert.title} ${alert.detail} ${alert.priority}`.toLowerCase().includes(query.toLowerCase()))
  const markRead = async (alert) => {
    setBusyId(alert.id)
    setActionError('')
    try { await markAlertRead(alert.id) } catch (error) { setActionError(error.message) } finally { setBusyId('') }
  }
  return <><PageIntro eyebrow="Response center" title="Alerts & notifications">Realtime alert records from the authenticated Firestore alerts collection. Alert updates are managed by the trusted Flask backend.</PageIntro>{actionError && <FirestoreNotice kind="error" message={actionError} />}<FirestoreNotice kind="live" message={`${records.length} alert record${records.length === 1 ? '' : 's'} loaded from Firestore.`} /><div className="alert-summary"><div><b>{records.filter((alert) => !alert.read).length}</b><span>Unread alerts</span></div><div><b>{records.filter((alert) => alert.priority === 'Critical').length}</b><span>Critical priority</span></div><div><b>{records.length}</b><span>Firestore records</span></div><div><b>Live</b><span>Listener status</span></div></div><div className="panel alert-panel"><div className="panel-head"><div><h3>Alert inbox</h3><p>Most recent notifications first.</p></div><div className="filter-pills"><button className="active">All</button></div></div>{visible.length ? visible.map((alert) => <div className={`alert-row ${alert.read ? 'read' : ''}`} key={alert.id}><div className={`alert-dot ${alert.priority.toLowerCase()}`}><Bell size={16} /></div><div className="alert-copy"><div><h3>{alert.title}</h3><span className={`priority ${alert.priority.toLowerCase()}`}>{alert.priority}</span></div><p>{alert.detail}</p><small>{alert.time}</small></div>{!alert.read && <button className="text-action" type="button" onClick={() => markRead(alert)} disabled={busyId === alert.id}>{busyId === alert.id ? 'Saving...' : 'Mark as read'}</button>}</div>) : <div className="empty">No Firestore alerts match the current filter.</div>}</div></>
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

function Sources() {
  const sources = [['URLhaus', 'Malware URL intelligence and payload context.', 'Configured', 'Use fetch below', 'cyan'], ['ThreatFox', 'IOC sharing and community threat observations.', 'Demo only', 'Not connected', 'cyan'], ['VirusTotal', 'Multi-engine file and URL reputation enrichment.', 'Demo only', 'Not connected', 'amber'], ['Public Cybersecurity Datasets', 'Curated research datasets for model evaluation.', 'Local data', 'Prepared locally', 'violet']]
  return <><PageIntro eyebrow="Intelligence inputs" title="Data sources"><span className="sample-label">SOURCE STATUS</span> URLhaus ingestion uses the protected Flask backend; other connectors remain demonstrations.</PageIntro><div className="source-grid">{sources.map(([name, desc, status, updated, tone]) => <div className="source-card" key={name}><div className="source-card-top"><div className={`source-logo ${tone}`}>{name.slice(0, 2).toUpperCase()}</div><span className={`source-status ${tone}`}><i />{status}</span></div><h3>{name}</h3><p>{desc}</p><div className="source-foot"><span>Last updated</span><b>{updated}</b></div>{name === 'URLhaus' ? <URLhausIngestionControl /> : <button className="source-btn" type="button" onClick={() => alert(`${name}: demonstration source details`)}>View source details <ChevronRight size={15} /></button>}</div>)}</div></>
}
function Reports() {
  const { records, loading, error } = useRealtimeThreats()
  if (loading) return <><PageIntro eyebrow="Analytics & exports" title="Reports">Loading authenticated Firestore records.</PageIntro><FirestoreNotice kind="loading" message="Waiting for report data..." /></>
  if (!records.length) return <><FirestoreNotice kind={error ? 'error' : 'empty'} message={error || 'No Firestore records are available for a report.'} /><div className="panel empty">Reports are generated from authenticated Firestore threat records. No fabricated metrics are shown.</div></>
  const normalized = records.map(normalizeThreatRecord)
  const counts = normalized.reduce((result, record) => { const category = record.category || 'Other'; result[category] = (result[category] || 0) + 1; return result }, {})
  const total = normalized.length
  const download = () => { const rows = [['Category', 'Count'], ...Object.entries(counts)]; const blob = new Blob([rows.map((row) => row.join(',')).join('\n')], { type: 'text/csv' }); const url = URL.createObjectURL(blob); const anchor = document.createElement('a'); anchor.href = url; anchor.download = 'cyberguard-firestore-report.csv'; anchor.click(); URL.revokeObjectURL(url) }
  return <><PageIntro eyebrow="Analytics & exports" title="Reports" action={<div className="button-group"><button className="outline-btn" onClick={download}><Download size={16} /> CSV</button><button className="primary-btn" onClick={() => window.print()}><Download size={16} /> Print / PDF</button></div>}>Report generated from authenticated Firestore threat records. No model accuracy is inferred here.</PageIntro><FirestoreNotice kind="live" message={`${total} Firestore record${total === 1 ? '' : 's'} included in this report.`} /><div className="report-stats"><div><span>Total records</span><b>{total}</b><small>Firestore</small></div><div><span>Categories present</span><b>{Object.keys(counts).length}</b><small>Observed</small></div><div><span>Emerging flags</span><b>{normalized.filter((record) => record.isEmerging).length}</b><small>Stored field</small></div><div><span>External feeds</span><b>0</b><small>Not connected</small></div></div><div className="panel"><div className="panel-head"><div><h3>Category distribution</h3><p>Counts from the current authenticated workspace.</p></div><FileBarChart size={19} /></div><div className="report-category-list">{Object.entries(counts).map(([name, count]) => <div key={name}><span>{name}</span><b>{count}</b><div className="progress"><i style={{ width: `${Math.max(4, Math.round((count / total) * 100))}%` }} /></div></div>)}</div></div></>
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

  return <><PageIntro eyebrow="Workspace configuration" title="Settings">Manage your local dashboard preferences and authentication methods. Firebase manages all credentials securely; CyberGuard never stores passwords.</PageIntro><div className="settings-grid"><div className="panel settings-card"><div className="panel-head"><div><h3>Profile settings</h3><p>How your analyst profile appears.</p></div><UserRound size={19} /></div><label>Display name<input defaultValue={user.displayName || user.email?.split('@')[0] || 'Analyst'} /></label><label>Email address<input value={user.email || ''} readOnly /></label><label>Role<input defaultValue="Security analyst" /></label><label>Project title<input defaultValue="Real-Time Automated Cyber Threat Classification and Emerging Threat Detection Framework" /></label><button className="primary-btn">Save profile</button></div><div className="panel settings-card account-card"><div className="panel-head"><div><h3>Authentication methods</h3><p>Provider status for the current Firebase account.</p></div><KeyRound size={19} /></div><div className="provider-badges"><span className={`provider-badge ${googleLinked ? 'linked' : ''}`}><i />Google {googleLinked ? 'linked' : 'not linked'}</span><span className={`provider-badge ${passwordLinked ? 'linked' : ''}`}><i />Email/Password {passwordLinked ? 'linked' : 'not linked'}</span></div><p className="account-help">Providers are linked to the same Firebase user ID, so linking a password does not create a duplicate account.</p>{accountError && <div className="settings-error"><AlertTriangle size={15} />{accountError}</div>}{accountMessage && <div className="settings-message"><CheckCircle2 size={15} />{accountMessage}</div>}{!passwordLinked ? <form onSubmit={handleLinkPassword} className="password-link-form"><PasswordInput label="New password" autoComplete="new-password" value={password} onChange={(event) => setPassword(event.target.value)} placeholder="At least 6 characters" /><PasswordInput label="Confirm password" autoComplete="new-password" value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)} placeholder="Repeat the password" /><button className="primary-btn" type="submit" disabled={accountBusy}>{accountBusy ? 'Linking...' : 'Set password and link account'}</button></form> : <div className="linked-state"><CheckCircle2 size={18} /><span><b>Email/Password is ready</b><small>You can sign in with {user.email} and the password you set.</small></span><button className="outline-btn" type="button" onClick={handlePasswordReset} disabled={accountBusy}>{accountBusy ? 'Sending...' : 'Send reset email'}</button></div>}</div><div className="panel settings-card"><div className="panel-head"><div><h3>Notification preferences</h3><p>Choose what reaches your alert inbox.</p></div><Bell size={19} /></div>{['Critical threat detections', 'Emerging threat predictions', 'Daily report summary', 'Data source health'].map((x, i) => <div className="toggle-row" key={x}><span><b>{x}</b><small>{i === 1 ? 'Sample predictions only' : 'Local dashboard notification'}</small></span><button className={`toggle ${i === 3 ? '' : 'on'}`}><i /></button></div>)}</div><div className="panel settings-card"><div className="panel-head"><div><h3>Dashboard preferences</h3><p>Adjust your workspace experience.</p></div><LayoutDashboard size={19} /></div><label>Default landing page<select defaultValue="Dashboard"><option>Dashboard</option><option>Live Threat Monitoring</option><option>Reports</option></select></label><label>Refresh interval<select defaultValue="30 seconds"><option>30 seconds</option><option>1 minute</option><option>5 minutes</option></select></label><div className="toggle-row"><span><b>Compact table rows</b><small>Show more records in less space</small></span><button className="toggle"><i /></button></div><button className="outline-btn">Reset preferences</button></div></div></>
}
const SETTINGS_STORAGE_KEY = 'cyberguard.localSettings'
const defaultLocalSettings = { notifications: { critical: true, emerging: true, daily: true, health: false, compact: false }, landingPage: 'Dashboard', refreshInterval: '30 seconds', displayName: '', role: 'Security analyst', projectTitle: 'Real-Time Automated Cyber Threat Classification and Emerging Threat Detection Framework' }
function readLocalSettings(user) {
  const fallback = { ...defaultLocalSettings, notifications: { ...defaultLocalSettings.notifications }, displayName: user.displayName || user.email?.split('@')[0] || 'Analyst' }
  try {
    const stored = JSON.parse(window.localStorage.getItem(SETTINGS_STORAGE_KEY) || 'null')
    return stored ? { ...fallback, ...stored, notifications: { ...fallback.notifications, ...(stored.notifications || {}) } } : fallback
  } catch { return fallback }
}

function SettingsPage({ user }) {
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [passwordLinked, setPasswordLinked] = useState(hasPasswordProvider(user))
  const [localSettings, setLocalSettings] = useState(() => readLocalSettings(user))
  const { notifications } = localSettings
  const googleLinked = hasGoogleProvider(user)
  useEffect(() => { try { window.localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(localSettings)) } catch { /* Browser storage is optional. */ } }, [localSettings])

  const saveProfile = () => { setError(''); window.localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(localSettings)); setMessage('Profile and presentation preferences saved locally in this browser.') }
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
    try { await sendPasswordReset(user.email); setMessage('If a password is configured, Firebase sent a reset email.') } catch (authError) { setError(getAuthErrorMessage(authError)) } finally { setBusy(false) }
  }
  const updateSetting = (name, value) => setLocalSettings((current) => ({ ...current, [name]: value }))
  const toggle = (name) => setLocalSettings((current) => ({ ...current, notifications: { ...current.notifications, [name]: !current.notifications[name] } }))
  const resetPreferences = () => { setLocalSettings({ ...defaultLocalSettings, displayName: user.displayName || user.email?.split('@')[0] || 'Analyst' }); window.localStorage.removeItem(SETTINGS_STORAGE_KEY); setMessage('Local presentation preferences reset.') }
  return <><PageIntro eyebrow="Workspace configuration" title="Settings">Manage Firebase account access and local presentation preferences. Firebase manages credentials securely; CyberGuard never stores passwords.</PageIntro>{(message || error) && <div className={`firestore-notice ${error ? 'error' : 'live'}`}><Database size={16} /><span>{error || message}</span></div>}<div className="settings-grid"><div className="panel settings-card"><div className="panel-head"><div><h3>Profile settings</h3><p>Saved locally in this browser; does not change Firebase account data.</p></div><UserRound size={19} /></div><label>Display name<input value={localSettings.displayName} onChange={(event) => updateSetting('displayName', event.target.value)} /></label><label>Email address<input value={user.email || ''} readOnly /></label><label>Role<input value={localSettings.role} onChange={(event) => updateSetting('role', event.target.value)} /></label><label>Project title<input value={localSettings.projectTitle} onChange={(event) => updateSetting('projectTitle', event.target.value)} /></label><button className="primary-btn" type="button" onClick={saveProfile}>Save local profile</button></div><div className="panel settings-card account-card"><div className="panel-head"><div><h3>Authentication methods</h3><p>Provider status for the current Firebase account.</p></div><KeyRound size={19} /></div><div className="provider-badges"><span className={`provider-badge ${googleLinked ? 'linked' : ''}`}><i />Google {googleLinked ? 'linked' : 'not linked'}</span><span className={`provider-badge ${passwordLinked ? 'linked' : ''}`}><i />Email/Password {passwordLinked ? 'linked' : 'not linked'}</span></div>{!passwordLinked ? <form onSubmit={linkPassword} className="password-link-form"><PasswordInput label="New password" autoComplete="new-password" value={password} onChange={(event) => setPassword(event.target.value)} placeholder="At least 6 characters" /><PasswordInput label="Confirm password" autoComplete="new-password" value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)} placeholder="Repeat the password" /><button className="primary-btn" type="submit" disabled={busy}>{busy ? 'Linking...' : 'Set password and link account'}</button></form> : <div className="linked-state"><CheckCircle2 size={18} /><span><b>Email/Password is ready</b><small>You can sign in with {user.email} and the password you set.</small></span><button className="outline-btn" type="button" onClick={resetPassword} disabled={busy}>{busy ? 'Sending...' : 'Send reset email'}</button></div>}</div><div className="panel settings-card"><div className="panel-head"><div><h3>Notification preferences</h3><p>Local presentation toggles only; no email or push delivery is connected.</p></div><Bell size={19} /></div>{[['critical','Critical threat detections'],['emerging','Emerging threat observations'],['daily','Daily report summary'],['health','Data source health']].map(([key, label]) => <div className="toggle-row" key={key}><span><b>{label}</b><small>Local presentation preference</small></span><button className={`toggle ${notifications[key] ? 'on' : ''}`} type="button" aria-pressed={notifications[key]} onClick={() => toggle(key)}><i /></button></div>)}</div><div className="panel settings-card"><div className="panel-head"><div><h3>Dashboard preferences</h3><p>Local presentation controls. Admin and Security Analyst permissions are not implemented.</p></div><LayoutDashboard size={19} /></div><label>Default landing page<select value={localSettings.landingPage} onChange={(event) => updateSetting('landingPage', event.target.value)}><option>Dashboard</option><option>Live Threat Monitoring</option><option>Reports</option></select></label><label>Refresh interval<select value={localSettings.refreshInterval} onChange={(event) => updateSetting('refreshInterval', event.target.value)}><option>30 seconds</option><option>1 minute</option><option>5 minutes</option></select></label><div className="toggle-row"><span><b>Compact table rows</b><small>Local presentation preference</small></span><button className={`toggle ${notifications.compact ? 'on' : ''}`} type="button" aria-pressed={notifications.compact} onClick={() => toggle('compact')}><i /></button></div><button className="outline-btn" type="button" onClick={resetPreferences}>Reset local preferences</button></div></div></>
}

function ThreatDetails() {
  const { id } = useParams()
  const { records, loading, error } = useRealtimeThreats()
  const [copied, setCopied] = useState(false)
  const threat = records.map(normalizeThreatRecord).find((record) => record.id === id)
  if (!threat && loading) return <><PageIntro eyebrow={`Threat record / ${id}`} title="Loading threat record">Waiting for the Firestore document snapshot.</PageIntro><FirestoreNotice kind="loading" message="Loading this threat from Firestore..." /></>
  if (!threat && error) return <><FirestoreNotice kind="error" message={error} /><SampleThreatDetails /></>
  if (!threat) return <SampleThreatDetails />
  const copyUrl = async () => { try { await navigator.clipboard.writeText(threat.malwareUrl); setCopied(true); setTimeout(() => setCopied(false), 1800) } catch { setCopied(false) } }
  return <><PageIntro eyebrow={`Firestore record / ${threat.id}`} title={threat.name} action={<NavLink className="outline-btn" to="/"><ChevronLeft size={16} /> Back to dashboard</NavLink>}>Full record view loaded from the authenticated threats collection.</PageIntro><div className="details-layout"><div className="panel detail-hero"><div className="modal-icon"><ShieldAlert size={24} /></div><Severity value={threat.severity} /><h2>{threat.name}</h2>{threat.malwareUrl ? <div className="threat-url"><span>Complete malware URL</span><div><code>{threat.malwareUrl}</code><button className="icon-btn" type="button" onClick={copyUrl} aria-label="Copy complete malware URL" title="Copy complete malware URL"><Copy size={15} /></button></div>{copied && <small>URL copied</small>}</div> : <p>{threat.summary}</p>}<div className="detail-grid"><span>Threat ID <b>{threat.id}</b></span><span>Category <b>{threat.category}</b></span><span>Source <b>{threat.source}</b></span><span>Detected <b>{threat.date}</b></span><span>Status <b>{threat.status}</b></span><span>Record source <b>Cloud Firestore</b></span></div></div><div className="panel"><div className="panel-head"><div><h3>Analyst notes</h3><p>Local notes for the demonstration record.</p></div><FileText size={19} /></div><textarea placeholder="Add an observation or response note..." /><button className="primary-btn">Save note</button></div></div></>
}

function SampleThreatDetails() { const { id } = useParams(); const threat = sampleThreats.find(t => t.id === id) || sampleThreats[0]; return <><PageIntro eyebrow={`Threat record / ${threat.id}`} title={threat.name} action={<NavLink className="outline-btn" to="/"><ChevronLeft size={16} /> Back to dashboard</NavLink>}>Full record view for a sample detection. No external enrichment is requested or connected.</PageIntro><div className="details-layout"><div className="panel detail-hero"><div className="modal-icon"><ShieldAlert size={24} /></div><Severity value={threat.severity} /><h2>{threat.name}</h2><p>{threat.summary}</p><div className="detail-grid"><span>Threat ID <b>{threat.id}</b></span><span>Category <b>{threat.category}</b></span><span>Source <b>{threat.source}</b></span><span>Detected <b>{threat.date}</b></span><span>Status <b>{threat.status}</b></span><span>Model confidence <b>96.8%</b></span></div></div><div className="panel"><div className="panel-head"><div><h3>Analyst notes</h3><p>Local notes for the demonstration record.</p></div><FileText size={19} /></div><textarea placeholder="Add an observation or response note..." /><button className="primary-btn">Save note</button></div></div></> }
export default App

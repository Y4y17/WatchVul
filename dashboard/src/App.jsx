import { useEffect, useRef, useState } from 'react'
import { api } from './api.js'
import Login from './pages/Login.jsx'
import Layout from './components/Layout.jsx'
import Dashboard from './pages/Dashboard.jsx'
import Vulns from './pages/Vulns.jsx'
import Sources from './pages/Sources.jsx'
import Pushes from './pages/Pushes.jsx'
import Runtime from './pages/Runtime.jsx'
import Logs from './pages/Logs.jsx'
import Runs from './pages/Runs.jsx'
import Users from './pages/Users.jsx'
import Settings from './pages/Settings.jsx'
import Audit from './pages/Audit.jsx'
import Security from './pages/Security.jsx'
import Reports from './pages/Reports.jsx'
import AIIntel from './pages/AIIntel.jsx'
import Data from './pages/Data.jsx'

const ROUTES = {
  '/': Dashboard,
  '/vulns': Vulns,
  '/sources': Sources,
  '/pushes': Pushes,
  '/runtime': Runtime,
  '/logs': Logs,
  '/runs': Runs,
  '/users': Users,
  '/settings': Settings,
  '/audit': Audit,
  '/security': Security,
  '/reports': Reports,
  '/ai-intel': AIIntel,
  '/data': Data,
}

function Boot() {
  return (
    <div className="boot-screen">
      <span className="boot-mark">◈</span>
      <span className="mono">漏洞情报运营控制平台 / INITIALIZING</span>
    </div>
  )
}

export default function App() {
  const [user, setUser] = useState(undefined)
  const [route, setRoute] = useState(() => window.location.hash.slice(1) || '/')
  const [idleWarning, setIdleWarning] = useState(false)
  const [idleLeft, setIdleLeft] = useState(60)
  const [idleMs, setIdleMs] = useState(30 * 60 * 1000)
  const idleResetRef = useRef(null)

  useEffect(() => {
    if (!user) return
    api.get('/security/policy')
      .then((d) => {
        const minutes = Number(d?.idle_minutes)
        setIdleMs(Number.isFinite(minutes) && minutes >= 0 ? minutes * 60 * 1000 : 30 * 60 * 1000)
      })
      .catch(() => {})
  }, [user])

  useEffect(() => {
    if (!user || !idleMs) return undefined
    let warningTimer
    let logoutTimer
    let countdownTimer

    const arm = () => {
      clearTimeout(warningTimer)
      clearTimeout(logoutTimer)
      clearInterval(countdownTimer)
      setIdleWarning(false)
      setIdleLeft(60)
      warningTimer = setTimeout(() => {
        setIdleWarning(true)
        setIdleLeft(60)
        countdownTimer = setInterval(() => setIdleLeft((n) => Math.max(0, n - 1)), 1000)
      }, Math.max(0, idleMs - 60 * 1000))
      logoutTimer = setTimeout(async () => {
        try { await api.post('/auth/logout') } catch { /* 服务端可能已判定过期 */ }
        setIdleWarning(false)
        setUser(null)
        window.location.hash = '/'
      }, idleMs)
    }

    idleResetRef.current = arm
    const events = ['pointerdown', 'keydown', 'wheel', 'touchstart', 'focus']
    events.forEach((event) => window.addEventListener(event, arm, { passive: true }))
    arm()
    return () => {
      idleResetRef.current = null
      clearTimeout(warningTimer)
      clearTimeout(logoutTimer)
      clearInterval(countdownTimer)
      events.forEach((event) => window.removeEventListener(event, arm))
    }
  }, [user, idleMs])

  useEffect(() => {
    api.get('/auth/me')
      .then((d) => setUser(d.user))
      .catch(() => setUser(null))
  }, [])

  useEffect(() => {
    const onHash = () => setRoute(window.location.hash.slice(1) || '/')
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  useEffect(() => {
    const id = requestAnimationFrame(() => document.documentElement.classList.add('is-ready'))
    return () => cancelAnimationFrame(id)
  }, [])

  if (user === undefined) return <Boot />
  if (!user) return <Login onSuccess={setUser} />

  const Page = ROUTES[route] || Dashboard
  return (
    <>
      <Layout user={user} route={route} onLogout={() => setUser(null)}>
        <Page user={user} />
      </Layout>
      {idleWarning && (
        <div className="idle-overlay" role="alertdialog" aria-label="会话即将过期">
          <div className="idle-card">
            <span className="idle-mark mono">◈</span>
            <p className="page-eyebrow mono"><span className="eyebrow-line" />SESSION IDLE</p>
            <h2>会话即将过期</h2>
            <p className="idle-desc">
              检测到 {idleMs / 60000} 分钟无操作，将在 <strong className="mono">{idleLeft}s</strong> 后自动退出。
              继续操作或点击下方按钮可延长会话。
            </p>
            <button className="btn btn-accent" onClick={() => idleResetRef.current?.()}>继续使用</button>
          </div>
        </div>
      )}
    </>
  )
}

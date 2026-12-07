import { useEffect, useState } from 'react'
import { api } from '../api.js'
import { setTheme, storedTheme, systemTheme } from '../theme.js'

const NAV = [
  { path: '/', label: '总览', code: 'OVERVIEW', icon: '◈', group: 'workspace' },
  { path: '/vulns', label: '漏洞管理', code: 'VULNERABILITIES', icon: '▦', group: 'workspace' },
  { path: '/pushes', label: '推送记录', code: 'PUSH LOG', icon: '↗', group: 'workspace' },
  { path: '/runtime', label: '运行状态', code: 'COLLECTOR', icon: '◉', group: 'workspace' },
  { path: '/logs', label: '日志中心', code: 'LOG CENTER', icon: '≡', group: 'workspace' },
  { path: '/runs', label: '巡检历史', code: 'RUN HISTORY', icon: '⌁', group: 'workspace' },
  { path: '/reports', label: '数据报表', code: 'ANALYTICS', icon: '▤', group: 'workspace' },
  { path: '/ai-intel', label: 'AI 情报', code: 'AI INTELLIGENCE', icon: '✦', group: 'workspace' },
  { path: '/sources', label: '数据源', code: 'SOURCES', icon: '⌁', group: 'workspace' },
  { path: '/users', label: '用户管理', code: 'USERS', icon: '◉', group: 'admin' },
  { path: '/settings', label: '系统设置', code: 'CONFIGURATION', icon: '⚙', group: 'admin' },
  { path: '/audit', label: '审计日志', code: 'AUDIT TRAIL', icon: '≡', group: 'admin' },
  { path: '/security', label: '安全中心', code: 'SECURITY', icon: '⌘', group: 'admin' },
  { path: '/data', label: '数据管理', code: 'DATA / BACKUP', icon: '▤', group: 'admin' },
]

export default function Layout({ user, route, children, onLogout }) {
  const [busy, setBusy] = useState(false)
  const [sidebarOpen, setSidebarOpen] = useState(false)
  const [collector, setCollector] = useState(null)
  const [theme, setThemeState] = useState(() => document.documentElement.dataset.theme || 'dark')
  const current = NAV.find((n) => n.path === route) || NAV[0]

  useEffect(() => {
    if (storedTheme()) return undefined
    const media = window.matchMedia?.('(prefers-color-scheme: light)')
    if (!media) return undefined
    const onChange = () => setThemeState(setTheme(systemTheme()))
    media.addEventListener('change', onChange)
    return () => media.removeEventListener('change', onChange)
  }, [])

  useEffect(() => {
    let alive = true
    const load = () => api.get('/collector/status')
      .then((d) => { if (alive) setCollector(d) })
      .catch(() => { if (alive) setCollector(null) })
    load()
    const timer = setInterval(load, 10000)
    return () => { alive = false; clearInterval(timer) }
  }, [])

  const logout = async () => {
    setBusy(true)
    try { await api.post('/auth/logout') } catch { /* 本地清理即可 */ }
    onLogout()
    window.location.hash = '/'
  }

  const go = (path) => {
    window.location.hash = path
    setSidebarOpen(false)
  }

  const toggleTheme = () => {
    const next = theme === 'light' ? 'dark' : 'light'
    setThemeState(setTheme(next))
  }

  return (
    <div className="console-shell">
      <div className="atmosphere" aria-hidden="true" />
      <div className="grid-overlay" aria-hidden="true" />

      <aside className={`sidebar ${sidebarOpen ? 'is-open' : ''}`}>
        <div className="sidebar-brand" onClick={() => go('/')} role="button" tabIndex={0}>
          <span className="brand-glyph">◈</span>
          <span className="brand-text">
            <strong>漏洞情报运营控制平台</strong>
            <small className="mono">VULN INTELLIGENCE OPS</small>
          </span>
        </div>

        <nav className="sidebar-nav" aria-label="主导航">
          <p className="nav-caption mono">WORKSPACE</p>
          {NAV.filter((n) => n.group === 'workspace').map((item) => (
            <button
              key={item.path}
              className={`nav-item ${route === item.path ? 'is-active' : ''}`}
              onClick={() => go(item.path)}
            >
              <span className="nav-icon mono" aria-hidden="true">{item.icon}</span>
              <span className="nav-text">{item.label}</span>
              <span className="nav-code mono">{item.code}</span>
            </button>
          ))}
          <p className="nav-caption mono nav-caption-gap">ADMINISTRATION</p>
          {NAV.filter((n) => n.group === 'admin').map((item) => (
            <button
              key={item.path}
              className={`nav-item ${route === item.path ? 'is-active' : ''}`}
              onClick={() => go(item.path)}
            >
              <span className="nav-icon mono" aria-hidden="true">{item.icon}</span>
              <span className="nav-text">{item.label}</span>
              <span className="nav-code mono">{item.code}</span>
            </button>
          ))}
        </nav>

        <div className="sidebar-foot mono">
          <span>LOCAL / SINGLE NODE</span>
          <span className="sidebar-foot-dot" />
          <span>v1.0</span>
        </div>
      </aside>

      {sidebarOpen && <button className="sidebar-backdrop" onClick={() => setSidebarOpen(false)} aria-label="关闭导航" />}

      <div className="console-main">
        <header className="console-topbar">
          <button className="mobile-menu" onClick={() => setSidebarOpen((v) => !v)} aria-label="打开导航">☰</button>
          <div className="topbar-title">
            <span className="topbar-code mono">{current.code}</span>
            <span className="topbar-label">{current.label}</span>
          </div>
          <button
            className={`live-badge mono ${collector?.online ? 'is-online' : 'is-offline'}`}
            onClick={() => { window.location.hash = '/runtime'; setSidebarOpen(false) }}
            title="查看采集器运行状态"
          >
            <span className="live-dot">●</span>
            {collector?.online ? '采集器在线' : '采集器离线'}
          </button>
          <button
            className="theme-toggle"
            onClick={toggleTheme}
            title={theme === 'light' ? '切换到深色主题' : '切换到浅色主题'}
            aria-label={theme === 'light' ? '切换到深色主题' : '切换到浅色主题'}
          >
            <span className="theme-toggle-icon" aria-hidden="true">{theme === 'light' ? '☾' : '☀'}</span>
            <span className="theme-toggle-label mono">{theme === 'light' ? '浅色' : '深色'}</span>
          </button>
          <div className="topbar-user">
            <span className="user-avatar mono">{(user.display_name || user.username).slice(0, 1).toUpperCase()}</span>
            <div className="user-meta">
              <span className="user-name">{user.display_name || user.username}</span>
              <span className="user-role mono">{user.role_label}</span>
            </div>
            <button className="logout-btn" onClick={logout} disabled={busy} title="退出登录" aria-label="退出登录">↪</button>
          </div>
        </header>

        <main className="console-content">{children}</main>

        <footer className="console-footer mono">
          <span>漏洞情报运营控制平台 / LOCAL OPS</span>
          <span>DB · vuln_v3.sqlite3</span>
        </footer>
      </div>
    </div>
  )
}

import { useEffect, useState } from 'react'
import { api } from '../api.js'
import { setTheme } from '../theme.js'

export default function Login({ onSuccess }) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [retryAfter, setRetryAfter] = useState(0)
  const [busy, setBusy] = useState(false)
  const [theme, setThemeState] = useState(() => document.documentElement.dataset.theme || 'dark')

  useEffect(() => {
    if (!retryAfter) return undefined
    const timer = setInterval(() => setRetryAfter((n) => Math.max(0, n - 1)), 1000)
    return () => clearInterval(timer)
  }, [retryAfter > 0])

  const submit = async (e) => {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      const data = await api.post('/auth/login', { username, password })
      onSuccess(data.user)
      window.location.hash = '/'
    } catch (err) {
      setError(err.message || '登录失败')
      setRetryAfter(err.code === 'RATE_LIMITED' ? Number(err.retry_after || 0) : 0)
    } finally {
      setBusy(false)
    }
  }

  const toggleTheme = () => {
    const next = theme === 'light' ? 'dark' : 'light'
    setThemeState(setTheme(next))
  }

  return (
    <div className="login-shell">
      <div className="atmosphere" aria-hidden="true" />
      <div className="grid-overlay" aria-hidden="true" />
      <button
        className="login-theme-toggle"
        onClick={toggleTheme}
        title={theme === 'light' ? '切换到深色主题' : '切换到浅色主题'}
        aria-label={theme === 'light' ? '切换到深色主题' : '切换到浅色主题'}
      >
        {theme === 'light' ? '☾' : '☀'}
      </button>

      <div className="login-card">
        <div className="login-rail" aria-hidden="true">
          <span className="login-rail-glyph">◈</span>
          <span className="login-rail-text mono">VULN INTEL</span>
        </div>

        <div className="login-main">
          <div className="login-brand">
            <span className="mono">漏洞情报运营控制平台 / LOCAL CONSOLE</span>
            <span className="login-version mono">v2.7</span>
          </div>

          <div className="login-intro">
            <p className="page-eyebrow mono"><span className="eyebrow-line" />VULNERABILITY OPERATIONS</p>
            <h1 className="login-title">漏洞情报运营控制平台</h1>
            <p className="login-desc mono">本地部署 · 角色权限 · 实时 SQLite</p>
          </div>

          <form className="login-form" onSubmit={submit}>
            <label className="form-field">
              <span className="form-label">用户名 / USERNAME</span>
              <input
                className="form-input"
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="admin"
                required
                autoFocus
              />
            </label>
            <label className="form-field">
              <span className="form-label">密码 / PASSWORD</span>
              <input
                className="form-input"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••"
                required
              />
            </label>
            {error && (
              <p className="form-error" role="alert">
                {error}
                {retryAfter > 0 && <span className="login-retry mono"> · {retryAfter}s 后重试</span>}
              </p>
            )}
            <button className="btn btn-accent login-submit" type="submit" disabled={busy || retryAfter > 0}>
              {retryAfter > 0 ? `已锁定 ${retryAfter}s` : busy ? '验证中…' : '进入控制台 →'}
            </button>
          </form>

          <p className="login-foot mono">首次使用默认账号 admin / admin123 · 登录后请在用户管理中修改密码</p>
        </div>
      </div>
    </div>
  )
}

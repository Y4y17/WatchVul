import { relativeTime } from '../utils.js'

// 顶部窄栏：标识 + 实时状态灯 + 最后同步 + 手动刷新
export default function Header({ error, loading, lastSync, onRefresh }) {
  return (
    <header className="site-header reveal">
      <div className="header-brand">
        <span className="brand-mark" aria-hidden="true">◈</span>
        <span className="brand-name">漏洞情报运营控制平台</span>
        <span className="brand-sep" aria-hidden="true">/</span>
        <span className="brand-sub">VULN INTELLIGENCE</span>
      </div>

      <div className="header-meta">
        <span className={`status-dot ${error ? 'is-error' : loading ? 'is-loading' : 'is-live'}`} aria-hidden="true" />
        <span className="status-text">
          {error ? '连接中断' : loading ? '同步中' : '实时连接'}
        </span>
        <span className="meta-divider" aria-hidden="true" />
        <span className="sync-label">最后同步</span>
        <time className="sync-time mono">{relativeTime(lastSync)}</time>
        <button
          className="refresh-btn"
          onClick={onRefresh}
          aria-label="立即刷新数据"
          title="立即刷新"
          disabled={loading}
        >
          <svg viewBox="0 0 24 24" width="15" height="15" aria-hidden="true">
            <path d="M21 12a9 9 0 1 1-2.64-6.36M21 4v5h-5" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        </button>
      </div>
    </header>
  )
}

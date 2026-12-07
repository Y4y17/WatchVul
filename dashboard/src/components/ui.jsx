import { useEffect } from 'react'
import { sevClass, sevCode } from '../utils.js'

/* ---------- 页头 ---------- */
export function PageHead({ code, title, subtitle, actions }) {
  return (
    <div className="page-head">
      <div>
        <p className="page-eyebrow mono"><span className="eyebrow-line" />{code}</p>
        <h1 className="page-title">{title}</h1>
        {subtitle && <p className="page-subtitle">{subtitle}</p>}
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </div>
  )
}

/* ---------- 搜索 / 选择 ---------- */
export function SearchBox({ value, onChange, placeholder = '搜索…', className = '' }) {
  return (
    <label className={`search-box ${className}`}>
      <svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true">
        <circle cx="11" cy="11" r="7" fill="none" stroke="currentColor" strokeWidth="1.7" />
        <path d="m20 20-3.5-3.5" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" />
      </svg>
      <input type="search" value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} />
    </label>
  )
}

export function SelectBox({ value, onChange, options, placeholder = '全部', className = '' }) {
  return (
    <label className={`select-box ${className}`}>
      <span className="sr-only">{placeholder}</span>
      <select value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="">{placeholder}</option>
        {options.map((o) => {
          const v = typeof o === 'string' ? o : o.value
          const l = typeof o === 'string' ? o : o.label
          return <option key={v} value={v}>{l}</option>
        })}
      </select>
    </label>
  )
}

/* ---------- 标签 ---------- */
export function SeverityBadge({ severity }) {
  return (
    <span className={`sev-badge ${sevClass(severity)}`}>
      <span className="sev-badge-dot" aria-hidden="true" />
      <span className="mono">{sevCode(severity)}</span>
    </span>
  )
}

const TONE_CLASS = {
  accent: 'is-accent', ok: 'is-ok', warn: 'is-warn', muted: 'is-muted',
  danger: 'is-warn', warning: 'is-warn', success: 'is-ok',
}
export function Pill({ children, tone = 'muted' }) {
  return <span className={`pill ${TONE_CLASS[tone] || 'is-muted'}`}>{children}</span>
}

const STATUS_LABEL = {
  pending: '待处理', processing: '处理中', resolved: '已修复', ignored: '已忽略',
}
export function WorkflowPill({ status }) {
  const tone = { pending: 'muted', processing: 'accent', resolved: 'ok', ignored: 'warn' }[status] || 'muted'
  return <Pill tone={tone}>{STATUS_LABEL[status] || status || '待处理'}</Pill>
}

/* ---------- 状态 ---------- */
export function LoadingState({ label = '载入中' }) {
  return <div className="table-state">{label}<span className="ellipsis">…</span></div>
}
export function EmptyState({ text = '没有匹配的记录' }) {
  return (
    <div className="table-state is-empty">
      <span className="empty-glyph" aria-hidden="true">∅</span>
      {text}
    </div>
  )
}

/* ---------- 分页 ---------- */
export function Pagination({ page, pageSize, total, onPage }) {
  const pages = Math.max(1, Math.ceil(total / pageSize))
  const from = total ? (page - 1) * pageSize + 1 : 0
  const to = Math.min(page * pageSize, total)
  return (
    <div className="pagination">
      <span className="page-info mono">{from}–{to} / {total}</span>
      <div className="page-controls">
        <button onClick={() => onPage(Math.max(1, page - 1))} disabled={page <= 1} aria-label="上一页">←</button>
        <span className="page-num mono">{page} / {pages}</span>
        <button onClick={() => onPage(Math.min(pages, page + 1))} disabled={page >= pages} aria-label="下一页">→</button>
      </div>
    </div>
  )
}

/* ---------- 表单 ---------- */
export function Field({ label, hint, children }) {
  return (
    <label className="form-field">
      <span className="form-label">{label}</span>
      {children}
      {hint && <span className="form-hint">{hint}</span>}
    </label>
  )
}

export function TextInput({ value, onChange, placeholder, type = 'text', ...rest }) {
  return (
    <input
      className="form-input"
      type={type}
      value={value ?? ''}
      onChange={(e) => onChange(e.target.value)}
      placeholder={placeholder}
      {...rest}
    />
  )
}

export function TextArea({ value, onChange, placeholder, rows = 3, ...rest }) {
  return (
    <textarea
      className="form-input form-textarea"
      rows={rows}
      value={value ?? ''}
      onChange={(e) => onChange(e.target.value)}
      placeholder={placeholder}
      {...rest}
    />
  )
}

export function Switch({ checked, onChange, disabled }) {
  return (
    <button
      type="button"
      className={`switch ${checked ? 'is-on' : ''}`}
      onClick={() => onChange(!checked)}
      disabled={disabled}
      aria-pressed={checked}
      aria-label={checked ? '关闭' : '开启'}
    >
      <span className="switch-knob" />
    </button>
  )
}

/* ---------- 模态框 ---------- */
export function Modal({ title, subtitle, children, onClose, footer, wide = false }) {
  useEffect(() => {
    const onKey = (e) => { if (e.key === 'Escape') onClose?.() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  return (
    <div className="modal-overlay" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose?.() }}>
      <div className={`modal ${wide ? 'is-wide' : ''}`} role="dialog" aria-modal="true" aria-label={title}>
        <div className="modal-head">
          <div>
            <h2 className="modal-title">{title}</h2>
            {subtitle && <p className="modal-subtitle mono">{subtitle}</p>}
          </div>
          <button className="modal-close" onClick={onClose} aria-label="关闭">×</button>
        </div>
        <div className="modal-body">{children}</div>
        {footer && <div className="modal-foot">{footer}</div>}
      </div>
    </div>
  )
}

/* ---------- 按钮 ---------- */
export function Button({ children, onClick, variant = 'default', disabled, type = 'button', title }) {
  return (
    <button
      type={type}
      className={`btn btn-${variant}`}
      onClick={onClick}
      disabled={disabled}
      title={title}
    >
      {children}
    </button>
  )
}

/* ---------- 轻提示 ---------- */
export function Toast({ message, onClose }) {
  useEffect(() => {
    if (!message) return undefined
    const t = setTimeout(onClose, 3200)
    return () => clearTimeout(t)
  }, [message, onClose])
  if (!message) return null
  return (
    <div className="toast" role="status">
      <span className="toast-mark">◈</span>
      <span>{message}</span>
      <button onClick={onClose} aria-label="关闭提示">×</button>
    </div>
  )
}

/* ---------- 统计卡 ---------- */
export function StatCard({ code, label, value, tone = 'default', onClick }) {
  return (
    <div className={`stat-card ${tone ? `tone-${tone}` : ''} ${onClick ? 'is-clickable' : ''}`} onClick={onClick}>
      <span className="stat-card-bar" />
      <div className="stat-card-body">
        <span className="stat-card-code mono">{code}</span>
        <strong className="stat-card-value mono">{value ?? '—'}</strong>
        <span className="stat-card-label">{label}</span>
      </div>
    </div>
  )
}

/* ---------- 面板 ---------- */
export function Panel({ title, code, children, className = '' }) {
  return (
    <section className={`panel ${className}`}>
      <div className="panel-head">
        <h2 className="panel-title">{title}</h2>
        {code && <span className="panel-code mono">{code}</span>}
      </div>
      <div className="panel-body">{children}</div>
    </section>
  )
}

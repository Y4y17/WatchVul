import { useEffect, useState } from 'react'
import { sevClass, sevCode, shortTime, truncate, pad } from '../utils.js'

const SEV_FILTERS = [
  { value: '', label: '全部' },
  { value: '严重', label: '严重' },
  { value: '高危', label: '高危' },
  { value: '中危', label: '中危' },
  { value: '低危', label: '低危' },
]

const PAGE_SIZE = 12

// 展开行：显示描述、来源、参考链接、检索结果
function DetailRow({ vuln }) {
  const refs = Array.isArray(vuln.references) ? vuln.references : []
  const gh = Array.isArray(vuln.github_search) ? vuln.github_search : []
  const tags = Array.isArray(vuln.tags) ? vuln.tags : []

  const normalize = (x) => typeof x === 'string' ? x : (x?.url || x?.html_url || x?.title || '')
  const links = [...refs, ...gh].map(normalize).filter(Boolean)

  return (
    <div className="detail-panel">
      <div className="detail-grid">
        <div className="detail-main">
          <p className="detail-label">描述 / DESCRIPTION</p>
          <p className="detail-desc">{vuln.description || truncate(vuln.title, 400) || '暂无描述'}</p>
          {vuln.solutions && (
            <>
              <p className="detail-label">修复方案 / SOLUTION</p>
              <p className="detail-desc">{vuln.solutions}</p>
            </>
          )}
        </div>
        <div className="detail-side">
          {tags.length > 0 && (
            <div className="detail-tags">
              {tags.map((t, i) => <span className="detail-tag" key={i}>{typeof t === 'string' ? t : t?.name || t}</span>)}
            </div>
          )}
          <p className="detail-label">元数据 / META</p>
          <p className="detail-meta mono">CVE　{vuln.cve || '—'}</p>
          <p className="detail-meta mono">披露　{vuln.disclosure || '—'}</p>
          <p className="detail-meta mono">来源　{vuln.source || '—'}</p>
          <p className="detail-meta mono">入库　{vuln.create_time || '—'}</p>
          {vuln.from && (
            <a className="detail-source" href={vuln.from} target="_blank" rel="noreferrer">
              查看原始来源 ↗
            </a>
          )}
        </div>
      </div>
      {links.length > 0 && (
        <div className="detail-links">
          <p className="detail-label">参考 / REFERENCES</p>
          <ul>
            {links.slice(0, 8).map((link, i) => (
              <li key={i}>
                <a href={link} target="_blank" rel="noreferrer" title={link}>{truncate(link, 90)}</a>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}

export default function VulnTable({ fetchVulns, refreshKey }) {
  const [q, setQ] = useState('')
  const [severity, setSeverity] = useState('')
  const [source, setSource] = useState('')
  const [pushed, setPushed] = useState('')
  const [page, setPage] = useState(1)
  const [sort, setSort] = useState('newest')
  const [result, setResult] = useState({ total: 0, items: [] })
  const [loading, setLoading] = useState(true)
  const [expanded, setExpanded] = useState(null)

  useEffect(() => {
    let alive = true
    setLoading(true)
    fetchVulns({ q, severity, source, pushed, page, pageSize: PAGE_SIZE, sort })
      .then((data) => { if (alive) { setResult(data); setLoading(false) } })
      .catch(() => { if (alive) setLoading(false) })
    return () => { alive = false }
  }, [q, severity, source, pushed, page, sort, refreshKey, fetchVulns])

  // 任一筛选变化回到第一页
  useEffect(() => { setPage(1) }, [q, severity, source, pushed, sort])

  const totalPages = Math.max(1, Math.ceil(result.total / PAGE_SIZE))
  const { items } = result

  return (
    <section className="table-section reveal" aria-labelledby="table-title">
      <div className="section-head table-head">
        <div className="table-head-left">
          <h2 className="section-title" id="table-title">VULNERABILITY LOG</h2>
          <span className="section-title-sub">漏洞清单 · <span className="mono">{result.total}</span> 条</span>
        </div>
        <div className="table-controls">
          <label className="search-box">
            <svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true">
              <circle cx="11" cy="11" r="7" fill="none" stroke="currentColor" strokeWidth="1.7" />
              <path d="m20 20-3.5-3.5" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" />
            </svg>
            <input
              type="search"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="搜索 CVE / 标题 / 描述"
              aria-label="搜索漏洞"
            />
          </label>
          <label className="select-box">
            <span className="sr-only">数据源筛选</span>
            <select value={source} onChange={(e) => setSource(e.target.value)} aria-label="筛选数据源">
              <option value="">全部来源</option>
              <option value="NVD">NVD</option>
              <option value="启明星辰">启明星辰</option>
              <option value="阿里云AVD">阿里云AVD</option>
              <option value="长亭">长亭</option>
              <option value="微步">微步</option>
              <option value="CISA KEV">CISA KEV</option>
              <option value="奇安信">奇安信</option>
              <option value="Seebug">Seebug</option>
            </select>
          </label>
          <label className="select-box">
            <span className="sr-only">推送状态筛选</span>
            <select value={pushed} onChange={(e) => setPushed(e.target.value)} aria-label="筛选推送状态">
              <option value="">推送状态</option>
              <option value="1">已推送</option>
              <option value="0">未推送</option>
            </select>
          </label>
        </div>
      </div>

      <div className="filter-row">
        <div className="chip-group" role="group" aria-label="按等级筛选">
          {SEV_FILTERS.map((f) => (
            <button
              key={f.value}
              className={`chip ${severity === f.value ? 'is-active' : ''}`}
              onClick={() => setSeverity(f.value)}
              aria-pressed={severity === f.value}
            >
              {f.label}
            </button>
          ))}
        </div>
        <button
          className="sort-btn mono"
          onClick={() => setSort((s) => s === 'newest' ? 'oldest' : 'newest')}
          title="切换排序"
        >
          {sort === 'newest' ? '最新 ↓' : '最早 ↑'}
        </button>
      </div>

      <div className="table-wrap">
        <table className="vuln-table">
          <thead>
            <tr>
              <th className="col-sev">等级</th>
              <th className="col-title">漏洞标题</th>
              <th className="col-cve">CVE</th>
              <th className="col-source">来源</th>
              <th className="col-disclosure">披露</th>
              <th className="col-status">状态</th>
              <th className="col-exp" aria-label="展开" />
            </tr>
          </thead>
          <tbody>
            {items.map((v) => {
              const isOpen = expanded === v.key
              return (
                <FragmentRow
                  key={v.key}
                  vuln={v}
                  open={isOpen}
                  onToggle={() => setExpanded(isOpen ? null : v.key)}
                />
              )
            })}
          </tbody>
        </table>

        {loading && <div className="table-state">载入中<span className="ellipsis">…</span></div>}
        {!loading && items.length === 0 && (
          <div className="table-state is-empty">
            <span className="empty-glyph" aria-hidden="true">∅</span>
            没有匹配的漏洞记录
          </div>
        )}
      </div>

      <div className="pagination">
        <span className="page-info mono">
          {result.total ? `${(page - 1) * PAGE_SIZE + 1}–${Math.min(page * PAGE_SIZE, result.total)} / ${result.total}` : '0 / 0'}
        </span>
        <div className="page-controls">
          <button onClick={() => setPage(p => Math.max(1, p - 1))} disabled={page <= 1} aria-label="上一页">←</button>
          <span className="page-num mono">{pad(page, 2)}</span>
          <button onClick={() => setPage(p => Math.min(totalPages, p + 1))} disabled={page >= totalPages} aria-label="下一页">→</button>
        </div>
      </div>
    </section>
  )
}

// 主行 + 可选展开行（用 React.Fragment 包裹两个 tr）
import { Fragment } from 'react'
function FragmentRow({ vuln, open, onToggle }) {
  return (
    <Fragment>
      <tr className={`vuln-row ${open ? 'is-open' : ''}`} onClick={onToggle}>
        <td className="col-sev">
          <span className={`sev-badge ${sevClass(vuln.severity)}`}>
            <span className="sev-badge-dot" aria-hidden="true" />
            <span className="mono">{sevCode(vuln.severity)}</span>
          </span>
        </td>
        <td className="col-title">
          <span className="vuln-title" title={vuln.title}>{truncate(vuln.title, 78)}</span>
        </td>
        <td className="col-cve mono">{vuln.cve || '—'}</td>
        <td className="col-source">{vuln.source}</td>
        <td className="col-disclosure mono">{shortTime(vuln.disclosure)}</td>
        <td className="col-status">
          <span className={`push-status ${vuln.pushed ? 'is-pushed' : ''}`}>
            {vuln.pushed ? '已推送' : '未推送'}
          </span>
        </td>
        <td className="col-exp">
          <span className={`exp-arrow ${open ? 'is-open' : ''}`} aria-hidden="true">+</span>
        </td>
      </tr>
      {open && (
        <tr className="detail-tr">
          <td colSpan={7}><DetailRow vuln={vuln} /></td>
        </tr>
      )}
    </Fragment>
  )
}

import { Fragment, useEffect, useMemo, useState } from 'react'
import { marked } from 'marked'
import DOMPurify from 'dompurify'
import { api, qs, download, useQuery } from '../api.js'
import {
  PageHead, SearchBox, SelectBox, Button, Pill, SeverityBadge,
  Pagination, LoadingState, EmptyState, Panel, StatCard, Field, TextArea,
} from '../components/ui.jsx'

const CATEGORIES = [
  { value: 'ai-native', label: 'AI 原生产品' },
  { value: 'ai-framework', label: 'AI 框架 / 基础设施' },
  { value: 'ai-plugin', label: '可接入 AI 的产品' },
  { value: 'ai-component', label: 'AI 组件' },
  { value: 'keyword', label: '词典判定' },
]

const SOURCES = [
  { value: 'model', label: '大模型精判' },
  { value: 'keyword-fallback', label: '词典降级' },
]

const REVIEW_STATUSES = [
  { value: 'pending', label: '待审核' },
  { value: 'approved', label: '已通过' },
  { value: 'rejected', label: '已驳回' },
]

const RELATED_OPTIONS = [
  { value: '1', label: 'AI 相关' },
  { value: '0', label: '非 AI 相关' },
]

// 报告生成时间范围（与漏洞管理页一致）
const RANGE_PRESETS = [
  { value: 'all', label: '全部时间' },
  { value: '7d', label: '近一周' },
  { value: '30d', label: '近一个月' },
  { value: '365d', label: '近一年' },
  { value: 'custom', label: '自定义区间' },
]
const RANGE_DAYS = { '7d': 7, '30d': 30, '365d': 365 }
function presetDate(preset, edge) {
  const days = RANGE_DAYS[preset]
  if (!days) return ''
  const d = new Date()
  if (edge === 'from') d.setDate(d.getDate() - days + 1)
  const p = (n) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`
}

const DOC_FIELDS = [
  ['name', '漏洞名称'],
  ['product', '产品信息'],
  ['affected_version', '漏洞影响版本'],
  ['detail', '漏洞详细信息'],
  ['root_cause', '漏洞成因'],
  ['attack_path', '攻击路径'],
  ['impact', '影响面'],
  ['detection', '检测与缓解建议'],
  ['poc', '漏洞复现 POC'],
  ['fix', '漏洞修复意见'],
]

// 需要大文本框的字段
const LONG_FIELDS = new Set(['detail', 'root_cause', 'attack_path', 'impact', 'detection', 'poc', 'fix'])
// 深度分析字段分组起始
const DEEP_START = 'root_cause'

function reviewTone(status) {
  if (status === 'approved') return 'ok'
  if (status === 'rejected') return 'warn'
  return 'accent'
}

function reviewLabel(status) {
  return REVIEW_STATUSES.find((s) => s.value === status)?.label || status || '待审核'
}

function syncLabel(status) {
  if (status === 'pending') return '待同步'
  if (status === 'synced') return '已同步'
  return '未同步'
}

function Detail({ item, onClose, onUpdated, onToast }) {
  const [tab, setTab] = useState('preview')
  const [draft, setDraft] = useState(() => ({ ...(item.doc || {}) }))
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)
  const locked = item.review_status !== 'pending'

  const html = useMemo(() => {
    try {
      return DOMPurify.sanitize(marked.parse(item.doc_markdown || ''))
    } catch {
      return '<p>无法渲染 Markdown，请切换到原文视图。</p>'
    }
  }, [item.doc_markdown])

  useEffect(() => {
    setDraft({ ...(item.doc || {}) })
    setTab('preview')
  }, [item.id, item.doc_version])

  const act = async (action) => {
    setBusy(true)
    try {
      const updated = await api.post(`/ai/docs/${item.id}/review`, { action, note })
      onUpdated(updated)
      onToast(action === 'approve' ? '已通过审核 · 状态：待同步' : '已驳回审核')
      onClose()
    } catch (err) {
      onToast(`审核失败：${err.message}`)
    } finally {
      setBusy(false)
    }
  }

  const save = async () => {
    setBusy(true)
    try {
      const updated = await api.patch(`/ai/docs/${item.id}`, { doc: draft })
      onUpdated(updated)
      setTab('preview')
      const sync = updated.file_sync
      onToast(sync?.ok ? '已保存并同步本地 Markdown 文件' : `已保存${sync?.reason ? `；${sync.reason}` : ''}`)
    } catch (err) {
      onToast(`保存失败：${err.message}`)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal is-wide review-modal" onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true">
        <div className="modal-head">
          <div>
            <p className="modal-subtitle mono">AI INTELLIGENCE / REVIEW · DOC v{item.doc_version || 1}</p>
            <h2 className="modal-title">{item.title}</h2>
          </div>
          <button className="modal-close" onClick={onClose} aria-label="关闭">×</button>
        </div>
        <div className="modal-body">
          <div className="detail-tags">
            <SeverityBadge severity={item.severity} />
            {item.related && <Pill tone="accent">🔥 AI 相关</Pill>}
            <Pill tone="accent">{CATEGORIES.find((c) => c.value === item.category)?.label || item.category || '未分类'}</Pill>
            <Pill tone="muted">置信度 {(item.confidence * 100).toFixed(0)}%</Pill>
            <Pill tone={reviewTone(item.review_status)}>{reviewLabel(item.review_status)}</Pill>
            <Pill tone={item.sync_status === 'pending' ? 'accent' : 'muted'}>{syncLabel(item.sync_status)}</Pill>
            <Pill tone={item.status === 'failed' ? 'warn' : 'ok'}>{item.status === 'failed' ? '生成失败' : '文档已生成'}</Pill>
            {item.doc?.poc_generated && (
              <Pill tone="warn">⚠️ POC 由 AI 生成</Pill>
            )}
          </div>
          <p className="notice-line mono">
            判定依据：{item.reason || '—'} · 来源：{item.judgment_source || '—'} · 模型：{item.model || '—'}
          </p>
          {item.error && <p className="form-error" role="alert">生成错误：{item.error}</p>}
          {item.reviewed_at && (
            <p className="notice-line mono">
              审核：{item.reviewer || '—'} · {item.reviewed_at}
              {item.review_note ? ` · 意见：${item.review_note}` : ''}
            </p>
          )}
          {locked && (
            <p className="review-lock-note">该文档已完成审核，内容已锁定。如需修改，请重新生成文档。</p>
          )}

          <div className="review-tabs" role="tablist" aria-label="文档视图">
            <button className={tab === 'preview' ? 'is-active' : ''} onClick={() => setTab('preview')} role="tab">渲染预览</button>
            <button className={tab === 'source' ? 'is-active' : ''} onClick={() => setTab('source')} role="tab">Markdown 原文</button>
            <button className={tab === 'edit' ? 'is-active' : ''} onClick={() => setTab('edit')} role="tab">编辑内容</button>
          </div>

          {tab === 'preview' && (
            <div className="md-preview" dangerouslySetInnerHTML={{ __html: html }} />
          )}
          {tab === 'source' && (
            <pre className="md-source mono">{item.doc_markdown || '—'}</pre>
          )}
          {tab === 'edit' && (
            <div className="ai-edit-grid">
              {DOC_FIELDS.map(([key, label]) => (
                <Fragment key={key}>
                  {key === DEEP_START && (
                    <div className="ai-edit-section-title">技术深度分析（基于参考链接整合）</div>
                  )}
                  {key === 'poc' && draft.poc_generated && (
                    <div className="ai-poc-warning" role="alert">
                      ⚠️ 该 POC 由 AI 生成，未经实测验证，仅供授权环境下的安全研究与复现验证
                    </div>
                  )}
                  <Field label={label}>
                    <TextArea
                      rows={LONG_FIELDS.has(key) ? 5 : 2}
                      value={draft[key] ?? ''}
                      onChange={(v) => setDraft((d) => ({ ...d, [key]: v }))}
                      disabled={locked}
                    />
                  </Field>
                </Fragment>
              ))}
              {locked && <p className="review-lock-note">审核完成后不可编辑。</p>}
            </div>
          )}

          <Field label="审核意见（可选）" hint="仅记录到审计日志与文档审核信息，不影响推送">
            <TextArea
              rows={2}
              value={note}
              onChange={setNote}
              placeholder="例如：已核对官方公告，影响版本确认无误"
            />
          </Field>

          <dl className="detail-list mono">
            <div><dt>唯一键</dt><dd>{item.vuln_key}</dd></div>
            <div><dt>CVE</dt><dd>{item.cve || '—'}</dd></div>
            <div><dt>本地文件</dt><dd>{item.doc_path || '—'}</dd></div>
            <div><dt>生成时间</dt><dd>{item.updated_at || '—'}</dd></div>
          </dl>
        </div>
        <div className="modal-foot review-foot">
          <Button onClick={() => download(`/ai/docs/${item.id}/download`, `${item.product || 'ai-doc'}.zip`)}>↓ 下载报告包</Button>
          <div className="review-actions">
            {tab === 'edit' && !locked && (
              <Button onClick={save} disabled={busy}>保存修改</Button>
            )}
            <Button variant="danger" onClick={() => act('reject')} disabled={busy}>驳回</Button>
            <Button variant="accent" onClick={() => act('approve')} disabled={busy}>通过审核</Button>
            <Button onClick={onClose}>关闭</Button>
          </div>
        </div>
      </div>
    </div>
  )
}

export default function AIIntel({ user }) {
  const canBootstrap = user?.role === 'admin' || user?.role === 'operator'
  const [q, setQ] = useState('')
  const [category, setCategory] = useState('')
  const [source, setSource] = useState('')
  const [relatedFilter, setRelatedFilter] = useState('')
  const [reviewStatus, setReviewStatus] = useState('')
  const [rangePreset, setRangePreset] = useState('all')
  const [fromDate, setFromDate] = useState('')
  const [toDate, setToDate] = useState('')
  const [exporting, setExporting] = useState(false)
  const [page, setPage] = useState(1)
  const [detail, setDetail] = useState(null)
  const [toast, setToast] = useState('')
  const [selected, setSelected] = useState([])
  const [batchNote, setBatchNote] = useState('')
  const [batchBusy, setBatchBusy] = useState(false)
  // 手动生成报告（复用采集器命令通道）
  const [showBootstrap, setShowBootstrap] = useState(false)
  const [bootstrapMax, setBootstrapMax] = useState(20)
  const [bootstrapBusy, setBootstrapBusy] = useState(false)
  const [bootstrapCmd, setBootstrapCmd] = useState(null)
  const [bootstrapMsg, setBootstrapMsg] = useState('')

  const rangeFrom = rangePreset === 'custom' ? fromDate : presetDate(rangePreset, 'from')
  const rangeTo = rangePreset === 'custom' ? toDate : presetDate(rangePreset, 'to')
  const rangeParams = { from: rangeFrom || '', to: rangeTo || '' }

  useEffect(() => { setPage(1); setSelected([]) }, [q, category, source, relatedFilter, reviewStatus, rangeFrom, rangeTo])

  // 批量下载：勾选优先，否则按当前筛选条件导出全部（后端上限 1000 份）
  const exportDocs = async () => {
    setExporting(true)
    try {
      const ids = selected.length ? `&ids=${encodeURIComponent(selected.join(','))}` : ''
      const name = await download(`/ai/docs/export${qs({ q, category, judgment_source: source, related: relatedFilter, review_status: reviewStatus, ...rangeParams })}${ids}`)
      setToast(`已导出：${name}（解压后见 漏洞报告/产品名/）`)
    } catch (err) {
      setToast(`导出失败：${err.message}`)
    } finally {
      setExporting(false)
    }
  }
  useEffect(() => {
    if (!toast) return undefined
    const t = setTimeout(() => setToast(''), 3200)
    return () => clearTimeout(t)
  }, [toast])

  const query = qs({
    q, category, judgment_source: source, related: relatedFilter,
    review_status: reviewStatus, ...rangeParams, page, pageSize: 20,
  })
  const { data, error, loading, reload } = useQuery(
    () => api.get(`/ai/docs${query}`), [q, category, source, relatedFilter, reviewStatus, rangeFrom, rangeTo, page], { interval: 15000 },
  )
  const { data: stats, reload: reloadStats } = useQuery(() => api.get('/ai/stats'), [], { interval: 30000 })

  const items = data?.items || []
  const allChecked = items.length > 0 && items.every((it) => selected.includes(it.id))

  const updateDetail = (updated) => {
    setDetail(updated)
    reload()
    reloadStats()
  }

  const batch = async (action) => {
    setBatchBusy(true)
    try {
      const res = await api.post('/ai/docs/batch-review', { ids: selected, action, note: batchNote })
      setToast(`已${action === 'approve' ? '通过' : '驳回'} ${res.updated} 条文档`)
      setSelected([])
      setBatchNote('')
      setDetail(null)
      reload()
      reloadStats()
    } catch (err) {
      setToast(`批量审核失败：${err.message}`)
    } finally {
      setBatchBusy(false)
    }
  }

  const toggle = (id) => {
    setSelected((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]))
  }

  const toggleAll = () => {
    setSelected(allChecked ? [] : items.map((it) => it.id))
  }

  const startBootstrap = async () => {
    setBootstrapBusy(true)
    setBootstrapMsg('正在下发命令…')
    try {
      const r = await api.post('/ai/bootstrap', { max_docs: bootstrapMax })
      setBootstrapCmd(r.id)
      setShowBootstrap(false)
      setBootstrapMsg(`命令 #${r.id} 已下发，采集器正在逐条分析，预计数分钟…`)
    } catch (err) {
      setBootstrapMsg(`下发失败：${err.message}`)
      setBootstrapBusy(false)
    }
  }

  // 轮询命令状态，完成后刷新文档列表与统计。
  useEffect(() => {
    if (!bootstrapCmd) return undefined
    let alive = true
    const timer = setInterval(async () => {
      try {
        const c = await api.get(`/commands/${bootstrapCmd}`)
        if (!alive) return
        if (c.status === 'done' || c.status === 'failed') {
          clearInterval(timer)
          setBootstrapBusy(false)
          setBootstrapCmd(null)
          setBootstrapMsg(c.status === 'done' ? `✓ ${c.result}` : `✗ ${c.error || c.result}`)
          reload()
          reloadStats()
        }
      } catch (err) {
        if (!alive) return
        clearInterval(timer)
        setBootstrapBusy(false)
        setBootstrapCmd(null)
        setBootstrapMsg(`查询状态失败：${err.message}`)
      }
    }, 2000)
    return () => { alive = false; clearInterval(timer) }
  }, [bootstrapCmd])

  return (
    <>
      <PageHead
        code="AI INTELLIGENCE"
        title="AI 情报"
        subtitle="全部漏洞 AI 报告 · AI 相关高亮 · 仅降级文档进入人工审核队列"
        actions={(
          <>
            <Button variant="accent" onClick={exportDocs} disabled={exporting || loading}>
              {exporting ? '下载中…' : selected.length ? `↓ 下载已选 ${selected.length} 份` : '↓ 批量下载报告'}
            </Button>
            {canBootstrap && (
              <Button variant="accent" onClick={() => setShowBootstrap((v) => !v)} disabled={bootstrapBusy}>
                {bootstrapBusy ? '生成中…' : '✦ 生成报告'}
              </Button>
            )}
            <Button onClick={() => { reload(); reloadStats() }} disabled={loading}>↻ 刷新</Button>
          </>
        )}
      />
      {error && <p className="form-error" role="alert">加载失败：{error}</p>}

      {showBootstrap && (
        <div className="ai-bootstrap-bar">
          <div className="ai-bootstrap-copy">
            <strong>从数据库生成 AI 深度报告</strong>
            <span>读取已有漏洞 → 本地粗筛 → 模型精判 → 抓参考链接 → 生成报告 → 落库待审核。已有报告的漏洞会跳过。</span>
          </div>
          <label className="ai-bootstrap-field">
            最多生成
            <input
              type="number"
              min="1"
              max="1000"
              value={bootstrapMax}
              onChange={(e) => setBootstrapMax(Number(e.target.value) || 1)}
            />
            份
          </label>
          <Button variant="accent" onClick={startBootstrap} disabled={bootstrapBusy}>开始生成</Button>
          <Button onClick={() => setShowBootstrap(false)} disabled={bootstrapBusy}>取消</Button>
        </div>
      )}
      {bootstrapMsg && (
        <p className={`ai-bootstrap-msg ${bootstrapCmd ? 'running' : ''}`} role="status">{bootstrapMsg}</p>
      )}

      <div className="stat-grid">
        <StatCard code="AI / DOCS" label="判定记录" value={stats?.total ?? '—'} tone="default" />
        <StatCard code="AI / REVIEW" label="待审核" value={stats?.pending_review ?? '—'} tone="accent" />
        <StatCard code="AI / APPROVED" label="已通过" value={stats?.approved ?? '—'} tone="ok" />
        <StatCard code="AI / SYNC" label="待同步" value={stats?.awaiting_sync ?? '—'} tone="warn" />
      </div>

      <Panel title="情报清单" code="DOCUMENT REVIEW QUEUE">
        <div className="filter-toolbar">
          <SearchBox value={q} onChange={setQ} placeholder="搜索标题 / CVE / 产品 / 判定理由" />
          <SelectBox value={category} onChange={setCategory} options={CATEGORIES} placeholder="全部类别" />
          <SelectBox value={source} onChange={setSource} options={SOURCES} placeholder="全部判定来源" />
          <SelectBox value={relatedFilter} onChange={setRelatedFilter} options={RELATED_OPTIONS} placeholder="全部相关性" />
          <SelectBox value={reviewStatus} onChange={setReviewStatus} options={REVIEW_STATUSES} placeholder="全部审核状态" />
          <SelectBox value={rangePreset} onChange={setRangePreset} options={RANGE_PRESETS} placeholder="生成时间" />
          {rangePreset === 'custom' && (
            <>
              <input type="date" className="form-input toolbar-input" value={fromDate}
                onChange={(e) => setFromDate(e.target.value)} aria-label="开始日期（按生成时间）" />
              <span className="mono" style={{ opacity: 0.6 }}>–</span>
              <input type="date" className="form-input toolbar-input" value={toDate}
                onChange={(e) => setToDate(e.target.value)} aria-label="结束日期（按生成时间）" />
            </>
          )}
        </div>

        {!!selected.length && (
          <div className="batch-bar">
            <span className="batch-count">已选 {selected.length} 条</span>
            <input
              className="form-input batch-note"
              value={batchNote}
              onChange={(e) => setBatchNote(e.target.value)}
              placeholder="批量审核意见（可选）"
            />
            <Button onClick={() => batch('approve')} variant="accent" disabled={batchBusy}>批量通过</Button>
            <Button onClick={() => batch('reject')} variant="danger" disabled={batchBusy}>批量驳回</Button>
            <Button onClick={() => setSelected([])} disabled={batchBusy}>取消选择</Button>
          </div>
        )}

        {loading && !data && <LoadingState />}
        {data && !items.length && <EmptyState text="尚无 AI 情报；满足推送条件的新漏洞会自动生成报告，AI 相关报告会高亮显示" />}
        {!!items.length && (
          <>
            <div className="table-wrap">
              <table className="vuln-table console-table">
                <thead>
                  <tr>
                    <th className="col-check"><input type="checkbox" checked={allChecked} onChange={toggleAll} aria-label="全选" /></th>
                    <th>漏洞</th><th>等级</th><th>产品</th><th>类别</th>
                    <th>审核状态</th><th>同步状态</th><th>文档</th><th>时间</th><th className="col-actions">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((item) => (
                    <tr key={item.id} onClick={() => setDetail(item)} className={`is-clickable${item.related ? ' is-ai-related' : ''}`}>
                      <td className="col-check" onClick={(e) => e.stopPropagation()}>
                        <input type="checkbox" checked={selected.includes(item.id)} onChange={() => toggle(item.id)} aria-label={`选择 ${item.title}`} />
                      </td>
                      <td>
                        <div className="cell-title">
                          {item.related && <span className="ai-related-mark">🔥 AI相关</span>}
                          {item.title}
                        </div>
                        <div className="cell-sub mono">{item.cve || item.vuln_key}</div>
                      </td>
                      <td><SeverityBadge severity={item.severity} /></td>
                      <td>{item.product || '—'}</td>
                      <td>{CATEGORIES.find((c) => c.value === item.category)?.label || item.category || '—'}</td>
                      <td><Pill tone={reviewTone(item.review_status)}>{reviewLabel(item.review_status)}</Pill></td>
                      <td><Pill tone={item.sync_status === 'pending' ? 'accent' : 'muted'}>{syncLabel(item.sync_status)}</Pill></td>
                      <td><Pill tone={item.status === 'failed' ? 'warn' : item.doc ? 'ok' : 'muted'}>{item.status === 'failed' ? '失败' : `v${item.doc_version || 1}`}</Pill></td>
                      <td className="mono cell-time">{item.updated_at || '—'}</td>
                      <td className="row-actions">
                        <button onClick={(e) => { e.stopPropagation(); setDetail(item) }}>审核</button>
                        <button onClick={(e) => { e.stopPropagation(); download(`/ai/docs/${item.id}/download`, `${item.product || 'ai-doc'}.zip`) }}>下载</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination page={page} pageSize={data.pageSize || 20} total={data.total || 0} onPage={setPage} />
          </>
        )}
      </Panel>

      {detail && <Detail item={detail} onClose={() => setDetail(null)} onUpdated={updateDetail} onToast={setToast} />}
      {toast && <div className="toast" role="status">{toast}</div>}
    </>
  )
}

import { Fragment, useEffect, useState } from 'react'
import { api, download, qs, useQuery } from '../api.js'
import {
  PageHead, SearchBox, SelectBox, SeverityBadge, WorkflowPill, Pill,
  Pagination, Modal, Field, TextInput, TextArea, Button, Toast,
  LoadingState, EmptyState,
} from '../components/ui.jsx'
import { shortTime, truncate, pad } from '../utils.js'

const PAGE_SIZE = 20
const SEVERITIES = ['严重', '高危', '中危', '低危']
const SOURCES = ['NVD', '启明星辰', 'CISA KEV', '长亭', '微步', '阿里云AVD', '奇安信', 'Seebug', 'Struts2', '其它']

// 入库时间范围预设（含自定义起止）；导出与列表共用
const RANGE_PRESETS = [
  { value: 'all', label: '全部时间' },
  { value: '7d', label: '近一周' },
  { value: '30d', label: '近一个月' },
  { value: '365d', label: '近一年' },
  { value: 'custom', label: '自定义区间' },
]
const RANGE_DAYS = { '7d': 7, '30d': 30, '365d': 365 }

function localDateStr(d) {
  const p = (n) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`
}

// presetDate('7d', 'from') => 一周前日期；'to' => 今天；'all' => 空
function presetDate(preset, edge) {
  const days = RANGE_DAYS[preset]
  if (!days) return ''
  const d = new Date()
  if (edge === 'from') d.setDate(d.getDate() - days + 1)
  return localDateStr(d)
}
const STATUS_OPTIONS = [
  { value: 'pending', label: '待处理' },
  { value: 'processing', label: '处理中' },
  { value: 'resolved', label: '已修复' },
  { value: 'ignored', label: '已忽略' },
]
const PRIORITY_OPTIONS = [
  { value: 'low', label: '低优先级' },
  { value: 'normal', label: '普通' },
  { value: 'high', label: '高优先级' },
  { value: 'urgent', label: '紧急' },
]
const PRIORITY_LABEL = { low: '低', normal: '普通', high: '高', urgent: '紧急' }
const WORK_ACTION = {
  status: '状态变更', assignee: '负责人变更', priority: '优先级变更',
  due_at: '截止日期变更', note: '备注更新', comment: '评论',
}

function normalizeLink(x) {
  return typeof x === 'string' ? x : (x?.url || x?.html_url || x?.title || '')
}

function Detail({ vuln, canEdit, onEdit }) {
  const { data: detail, reload } = useQuery(() => api.get(`/vulns/${vuln.id}`), [vuln.id])
  const [comment, setComment] = useState('')
  const [posting, setPosting] = useState(false)
  const log = detail?.worklog || []
  const refs = (vuln.references || []).map(normalizeLink).filter(Boolean)
  const cpe = detail?.cpe || vuln.cpe || []
  const poc = [...(vuln.poc || []), ...(vuln.github_search || [])]
    .map(normalizeLink).filter(Boolean)
    .filter((link, i, arr) => arr.indexOf(link) === i)

  const post = async () => {
    setPosting(true)
    try {
      await api.post(`/vulns/${vuln.id}/comments`, { text: comment })
      setComment('')
      reload()
    } finally {
      setPosting(false)
    }
  }

  return (
    <div className="detail-panel">
      <div className="detail-head-row">
        <div>
          <p className="detail-label">描述 / DESCRIPTION</p>
          <p className="detail-desc">{vuln.description || '暂无描述'}</p>
          {vuln.solutions && (
            <>
              <p className="detail-label detail-label-gap">修复方案 / SOLUTION</p>
              <p className="detail-desc">{vuln.solutions}</p>
            </>
          )}
        </div>
        <div className="detail-side">
          <p className="detail-label">处置 / WORKFLOW</p>
          <p className="detail-meta"><WorkflowPill status={vuln.meta?.status} /></p>
          <p className="detail-meta mono">负责人　{vuln.meta?.assignee || '—'}</p>
          <p className="detail-meta mono">优先级　{PRIORITY_LABEL[vuln.meta?.priority] || '普通'}</p>
          <p className="detail-meta mono">截止日　{vuln.meta?.due_at || '—'}</p>
          <p className="detail-meta mono">更新于　{vuln.meta?.updated_at || '—'}</p>
          {vuln.meta?.note && <p className="detail-meta">备注：{vuln.meta.note}</p>}
          {canEdit && <Button className="detail-edit-btn" onClick={() => onEdit(vuln)}>编辑处置</Button>}
          <p className="detail-label detail-label-gap">元数据 / META</p>
          <p className="detail-meta mono">KEY　{vuln.key}</p>
          <p className="detail-meta mono">CVE　{vuln.cve || '—'}</p>
          <p className="detail-meta mono">来源　{vuln.source}</p>
          <p className="detail-meta mono">入库　{vuln.create_time || '—'}</p>
          {vuln.from && <a className="detail-source" href={vuln.from} target="_blank" rel="noreferrer">查看原始来源 ↗</a>}
        </div>
      </div>

      {(Number(vuln.cvss_score) > 0 || vuln.cvss_vector) && (
        <div className="detail-tech">
          <p className="detail-label">威胁指标 / CVSS</p>
          <div className="cvss-line">
            <span className="cvss-score mono">{Number(vuln.cvss_score || 0).toFixed(1)}</span>
            <code className="cvss-vector mono">{vuln.cvss_vector || '—'}</code>
          </div>
        </div>
      )}

      {cpe.length > 0 && (
        <div className="detail-cpe">
          <p className="detail-label">受影响产品 / CPE</p>
          <div className="cpe-list mono">
            {cpe.slice(0, 12).map((entry, i) => (
              <div className="cpe-item" key={i}>
                <span className="cpe-product">{entry.product || '—'}</span>
                <span className="cpe-vendor">{entry.vendor || '—'}</span>
                <span className="cpe-version">
                  {entry.version_start_including || entry.version_start_excluding || '*'}
                  {' → '}
                  {entry.version_end_including || entry.version_end_excluding || '*'}
                </span>
                <span className="cpe-criteria" title={entry.criteria}>{entry.criteria}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {poc.length > 0 && (
        <div className="detail-links is-poc">
          <p className="detail-label">EXP / POC 线索</p>
          <ul>
            {poc.slice(0, 10).map((link, i) => (
              <li key={i}><a href={link} target="_blank" rel="noreferrer" title={link}>{truncate(link, 90)}</a></li>
            ))}
          </ul>
        </div>
      )}

      <div className="worklog-section">
        <p className="detail-label">处置记录 / WORKLOG</p>
        {log.length ? (
          <ol className="worklog-list">
            {log.map((w) => (
              <li className="worklog-item" key={w.id}>
                <span className="worklog-dot" aria-hidden="true" />
                <div>
                  <p className="worklog-head mono">
                    {WORK_ACTION[w.action] || w.action} · {w.username || 'system'} · {w.created_at}
                  </p>
                  <p className="worklog-text mono">
                    {w.action === 'comment' ? w.comment : `${w.from_value || '—'} → ${w.to_value || '—'}`}
                  </p>
                </div>
              </li>
            ))}
          </ol>
        ) : <p className="panel-empty mono">暂无处置记录</p>}
        {canEdit && (
          <div className="worklog-compose">
            <TextInput value={comment} onChange={setComment} placeholder="添加处置评论，记录分析结论或处理进展…" />
            <Button onClick={post} disabled={posting || !comment.trim()}>{posting ? '提交中…' : '发表评论'}</Button>
          </div>
        )}
      </div>

      {(vuln.tags || []).length > 0 && (
        <div className="detail-tags">
          {vuln.tags.map((t, i) => <span className="detail-tag" key={i}>{typeof t === 'string' ? t : t?.name || t}</span>)}
        </div>
      )}
      {refs.length > 0 && (
        <div className="detail-links">
          <p className="detail-label">参考 / REFERENCES</p>
          <ul>
            {refs.slice(0, 10).map((link, i) => (
              <li key={i}><a href={link} target="_blank" rel="noreferrer" title={link}>{truncate(link, 90)}</a></li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}

export default function Vulns({ user }) {
  const canEdit = user.role === 'admin' || user.role === 'operator'
  const [q, setQ] = useState('')
  const [severity, setSeverity] = useState('')
  const [source, setSource] = useState('')
  const [pushed, setPushed] = useState('')
  const [status, setStatus] = useState('')
  const [priority, setPriority] = useState('')
  const [assignee, setAssignee] = useState('')
  const [sort, setSort] = useState('newest')
  const [rangePreset, setRangePreset] = useState('all')
  const [fromDate, setFromDate] = useState('')
  const [toDate, setToDate] = useState('')
  const [page, setPage] = useState(1)
  const [expanded, setExpanded] = useState(null)
  const [selected, setSelected] = useState(() => new Set())
  const [batchStatus, setBatchStatus] = useState('')
  const [batchPriority, setBatchPriority] = useState('')
  const [editing, setEditing] = useState(null)
  const [form, setForm] = useState({ status: 'pending', assignee: '', note: '', priority: 'normal', due_at: '' })
  const [saving, setSaving] = useState(false)
  const [batching, setBatching] = useState(false)
  const [exporting, setExporting] = useState(false)
  const [toast, setToast] = useState('')

  useEffect(() => { setPage(1); setSelected(new Set()) }, [q, severity, source, pushed, status, priority, assignee, sort, rangePreset, fromDate, toDate])

  // 入库时间范围：预设（近一周/近一月/近一年）或自定义起止，作用于列表查询与导出
  const rangeFrom = rangePreset === 'custom' ? fromDate : presetDate(rangePreset, 'from')
  const rangeTo = rangePreset === 'custom' ? toDate : presetDate(rangePreset, 'to')
  const rangeParams = { from: rangeFrom || '', to: rangeTo || '' }

  const { data, error, loading, reload } = useQuery(
    () => api.get(`/vulns${qs({ q, severity, source, pushed, status, priority, assignee, sort, ...rangeParams, page, pageSize: PAGE_SIZE })}`),
    [q, severity, source, pushed, status, priority, assignee, sort, rangeFrom, rangeTo, page]
  )

  const openEdit = (v) => {
    setEditing(v)
    setForm({
      status: v.meta?.status || 'pending',
      assignee: v.meta?.assignee || '',
      note: v.meta?.note || '',
      priority: v.meta?.priority || 'normal',
      due_at: v.meta?.due_at || '',
    })
  }

  const save = async () => {
    setSaving(true)
    try {
      await api.patch(`/vulns/${editing.id}/meta`, form)
      setEditing(null)
      setToast('处置信息已保存')
      reload()
    } catch (e) {
      setToast(`保存失败：${e.message}`)
    } finally {
      setSaving(false)
    }
  }

  const applyBatch = async () => {
    if (!batchStatus && !batchPriority) { setToast('请先选择要批量设置的字段'); return }
    setBatching(true)
    try {
      const patch = {}
      if (batchStatus) patch.status = batchStatus
      if (batchPriority) patch.priority = batchPriority
      const r = await api.post('/vulns/batch', { ids: [...selected], patch })
      setToast(`已批量更新 ${r.changed} 条漏洞`)
      setSelected(new Set())
      reload()
    } catch (e) {
      setToast(`批量操作失败：${e.message}`)
    } finally {
      setBatching(false)
    }
  }

  const exportCsv = async () => {
    setExporting(true)
    try {
      const name = await download(`/vulns/export${qs({ q, severity, source, pushed, status, priority, assignee, sort, ...rangeParams })}`)
      setToast(`已导出：${name}`)
    } catch (e) {
      setToast(`导出失败：${e.message}`)
    } finally {
      setExporting(false)
    }
  }

  const exportXlsx = async () => {
    setExporting(true)
    try {
      const name = await download(`/vulns/export-xlsx${qs({ q, severity, source, pushed, status, priority, assignee, sort, ...rangeParams })}`)
      setToast(`已导出：${name}`)
    } catch (e) {
      setToast(`导出失败：${e.message}`)
    } finally {
      setExporting(false)
    }
  }

  const items = data?.items || []
  const total = data?.total || 0
  const allSelected = items.length > 0 && items.every((v) => selected.has(v.id))

  return (
    <>
      <PageHead
        code="VULNERABILITIES / MANAGEMENT"
        title="漏洞管理"
        subtitle="全量漏洞检索、工单处置、负责人与优先级维护"
        actions={
          <>
            <Button onClick={exportCsv} disabled={exporting}>{exporting ? '导出中…' : '↓ 导出 CSV'}</Button>
            <Button onClick={exportXlsx} disabled={exporting}>{exporting ? '导出中…' : '↓ 导出 XLSX'}</Button>
            <Button onClick={reload} disabled={loading}>↻ 刷新</Button>
          </>
        }
      />
      {error && <p className="form-error" role="alert">加载失败：{error}</p>}

      <div className="console-table-wrap">
        <div className="filter-toolbar">
          <SearchBox value={q} onChange={setQ} placeholder="搜索标题 / CVE / 描述 / KEY" className="toolbar-search" />
          <SelectBox value={severity} onChange={setSeverity} options={SEVERITIES} placeholder="全部等级" />
          <SelectBox value={source} onChange={setSource} options={SOURCES} placeholder="全部来源" />
          <SelectBox value={status} onChange={setStatus} options={STATUS_OPTIONS} placeholder="全部处置状态" />
          <SelectBox value={priority} onChange={setPriority} options={PRIORITY_OPTIONS} placeholder="全部优先级" />
          <SelectBox value={pushed} onChange={setPushed} options={[{ value: '1', label: '已推送' }, { value: '0', label: '未推送' }]} placeholder="推送状态" />
          <SelectBox value={rangePreset} onChange={setRangePreset} options={RANGE_PRESETS} placeholder="时间范围" />
          {rangePreset === 'custom' && (
            <>
              <input type="date" className="form-input toolbar-input" value={fromDate}
                onChange={(e) => setFromDate(e.target.value)} aria-label="开始日期（按入库时间）" />
              <span className="mono" style={{ opacity: 0.6 }}>–</span>
              <input type="date" className="form-input toolbar-input" value={toDate}
                onChange={(e) => setToDate(e.target.value)} aria-label="结束日期（按入库时间）" />
            </>
          )}
          <input className="form-input toolbar-input" value={assignee} onChange={(e) => setAssignee(e.target.value)} placeholder="负责人" aria-label="搜索负责人" />
        </div>
        <div className="filter-summary mono">
          <span>{total} 条匹配</span>
          <button onClick={() => setSort((s) => s === 'newest' ? 'oldest' : 'newest')}>
            {sort === 'newest' ? '最新优先 ↓' : '最早优先 ↑'}
          </button>
        </div>

        {canEdit && selected.size > 0 && (
          <div className="batch-bar">
            <span className="mono">已选 {selected.size} 条</span>
            <SelectBox value={batchStatus} onChange={setBatchStatus} options={STATUS_OPTIONS} placeholder="批量状态" />
            <SelectBox value={batchPriority} onChange={setBatchPriority} options={PRIORITY_OPTIONS} placeholder="批量优先级" />
            <Button variant="accent" onClick={applyBatch} disabled={batching}>{batching ? '处理中…' : '应用到已选'}</Button>
            <button className="batch-clear" onClick={() => setSelected(new Set())}>取消选择</button>
          </div>
        )}

        <div className="table-wrap">
          <table className="vuln-table console-table">
            <thead>
              <tr>
                {canEdit && <th className="col-check"><input type="checkbox" checked={allSelected} onChange={(e) => {
                  const next = new Set(selected)
                  for (const v of items) e.target.checked ? next.add(v.id) : next.delete(v.id)
                  setSelected(next)
                }} aria-label="全选本页" /></th>}
                <th className="col-sev">等级</th>
                <th className="col-title">漏洞标题</th>
                <th className="col-cve">CVE</th>
                <th className="col-source">来源</th>
                <th className="col-priority">优先级</th>
                <th className="col-workflow">处置状态</th>
                <th className="col-status">推送</th>
                <th className="col-time">入库</th>
                <th className="col-exp" aria-label="展开" />
              </tr>
            </thead>
            <tbody>
              {items.map((v) => {
                const open = expanded === v.key
                return (
                  <Fragment key={v.key}>
                    <tr className={`vuln-row ${open ? 'is-open' : ''}`} onClick={() => setExpanded(open ? null : v.key)}>
                      {canEdit && <td className="col-check" onClick={(e) => e.stopPropagation()}>
                        <input type="checkbox" checked={selected.has(v.id)} onChange={(e) => {
                          const next = new Set(selected)
                          e.target.checked ? next.add(v.id) : next.delete(v.id)
                          setSelected(next)
                        }} aria-label={`选择 ${v.cve || v.key}`} />
                      </td>}
                      <td className="col-sev"><SeverityBadge severity={v.severity} /></td>
                      <td className="col-title"><span className="vuln-title" title={v.title}>{truncate(v.title, 70)}</span></td>
                      <td className="col-cve mono">{v.cve || '—'}</td>
                      <td className="col-source">{v.source}</td>
                      <td className="col-priority"><Pill tone={v.meta?.priority === 'urgent' ? 'danger' : v.meta?.priority === 'high' ? 'warn' : 'muted'}>{PRIORITY_LABEL[v.meta?.priority] || '普通'}</Pill></td>
                      <td className="col-workflow"><WorkflowPill status={v.meta?.status} /></td>
                      <td className="col-status"><Pill tone={v.pushed ? 'accent' : 'muted'}>{v.pushed ? '已推送' : '未推送'}</Pill></td>
                      <td className="col-time mono">{shortTime(v.create_time)}</td>
                      <td className="col-exp"><span className={`exp-arrow ${open ? 'is-open' : ''}`}>+</span></td>
                    </tr>
                    {open && (
                      <tr className="detail-tr">
                        <td colSpan={canEdit ? 10 : 9}><Detail vuln={v} canEdit={canEdit} onEdit={openEdit} /></td>
                      </tr>
                    )}
                  </Fragment>
                )
              })}
            </tbody>
          </table>
          {loading && <LoadingState />}
          {!loading && !items.length && !error && <EmptyState text="没有匹配的漏洞记录" />}
        </div>

        <Pagination page={page} pageSize={PAGE_SIZE} total={total} onPage={setPage} />
      </div>

      {editing && (
        <Modal
          title="编辑处置信息"
          subtitle={`VULN #${pad(editing.id, 4)} · ${editing.cve || editing.key}`}
          onClose={() => setEditing(null)}
          footer={
            <>
              <Button onClick={() => setEditing(null)}>取消</Button>
              <Button variant="accent" onClick={save} disabled={saving}>{saving ? '保存中…' : '保存'}</Button>
            </>
          }
        >
          <Field label="处置状态">
            <select className="form-input" value={form.status} onChange={(e) => setForm({ ...form, status: e.target.value })}>
              {STATUS_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
            </select>
          </Field>
          <Field label="优先级">
            <select className="form-input" value={form.priority} onChange={(e) => setForm({ ...form, priority: e.target.value })}>
              {PRIORITY_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
            </select>
          </Field>
          <Field label="截止日期" hint="留空表示不设截止">
            <input className="form-input" type="date" value={form.due_at} onChange={(e) => setForm({ ...form, due_at: e.target.value })} />
          </Field>
          <Field label="负责人">
            <TextInput value={form.assignee} onChange={(v) => setForm({ ...form, assignee: v })} placeholder="输入姓名或团队" />
          </Field>
          <Field label="处理备注">
            <TextArea value={form.note} onChange={(v) => setForm({ ...form, note: v })} placeholder="记录处置过程、影响范围等" rows={4} />
          </Field>
        </Modal>
      )}
      <Toast message={toast} onClose={() => setToast('')} />
    </>
  )
}

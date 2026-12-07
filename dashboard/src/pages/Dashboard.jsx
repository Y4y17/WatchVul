import { useCallback, useState } from 'react'
import { api, qs, useQuery } from '../api.js'
import Hero from '../components/Hero.jsx'
import SeverityBar from '../components/SeverityBar.jsx'
import VulnTable from '../components/VulnTable.jsx'
import StatusStrip from '../components/StatusStrip.jsx'
import { PageHead, StatCard, Panel, Button, Toast } from '../components/ui.jsx'

const WORKFLOW = [
  { key: 'pending', label: '待处理', code: 'PENDING', tone: 'muted' },
  { key: 'processing', label: '处理中', code: 'PROCESSING', tone: 'accent' },
  { key: 'resolved', label: '已修复', code: 'RESOLVED', tone: 'ok' },
  { key: 'ignored', label: '已忽略', code: 'IGNORED', tone: 'warn' },
]

export default function Dashboard() {
  const { data: overview, error, loading, reload } = useQuery(
    () => api.get('/overview'), [], { interval: 60000 }
  )
  const [tick, setTick] = useState(0)
  const [toast, setToast] = useState('')

  const fetchVulns = useCallback((params) => api.get(`/vulns${qs(params)}`), [])

  const refreshAll = () => { reload(); setTick((t) => t + 1); setToast('数据已刷新') }

  const trend = overview?.trend || []
  const maxTrend = Math.max(1, ...trend.map((d) => d.n))

  return (
    <>
      <PageHead
        code="OVERVIEW / LIVE INTELLIGENCE"
        title="情报总览"
        subtitle="来自本地 SQLite 的实时漏洞态势 · 每分钟自动刷新"
        actions={<Button onClick={refreshAll} disabled={loading}>{loading ? '刷新中…' : '↻ 刷新数据'}</Button>}
      />
      {error && <p className="form-error" role="alert">API 连接失败：{error}</p>}

      <div className="stat-grid">
        <StatCard code="TOTAL" label="漏洞总量" value={overview?.total ?? '—'} tone="accent" onClick={() => { window.location.hash = '/vulns' }} />
        <StatCard code="24H NEW" label="近 24 小时新增" value={overview?.recent_24h ?? '—'} />
        <StatCard code="7D NEW" label="近 7 天新增" value={overview?.recent_7d ?? '—'} />
        <StatCard code="PUSHED" label="已推送钉钉" value={overview?.pushed ?? '—'} tone="ok" onClick={() => { window.location.hash = '/pushes' }} />
      </div>

      <Hero overview={overview} />
      <SeverityBar severity={overview?.severity} />

      <div className="dashboard-split">
        <Panel title="处置工作流" code="WORKFLOW STATUS">
          <div className="workflow-grid">
            {WORKFLOW.map((w) => (
              <button key={w.key} className="workflow-item" onClick={() => { window.location.hash = '/vulns' }}>
                <span className={`workflow-dot tone-${w.tone}`} />
                <span className="workflow-label">{w.label}</span>
                <strong className="mono">{overview?.workflow?.[w.key] ?? '—'}</strong>
                <small className="mono">{w.code}</small>
              </button>
            ))}
          </div>
        </Panel>
        <Panel title="近 7 日入库趋势" code="INGEST TREND">
          {trend.length ? (
            <div className="trend-chart">
              {trend.map((d) => (
                <div className="trend-col" key={d.d} title={`${d.d} · ${d.n} 条`}>
                  <span className="trend-value mono">{d.n}</span>
                  <span className="trend-bar" style={{ height: `${Math.max(4, (d.n / maxTrend) * 100)}%` }} />
                  <span className="trend-date mono">{d.d.slice(5)}</span>
                </div>
              ))}
            </div>
          ) : <p className="panel-empty mono">NO DATA IN LAST 7 DAYS</p>}
        </Panel>
      </div>

      <VulnTable fetchVulns={fetchVulns} refreshKey={tick} />
      <StatusStrip overview={overview} />
      <Toast message={toast} onClose={() => setToast('')} />
    </>
  )
}

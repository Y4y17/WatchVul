import { useState } from 'react'
import { api, qs, useQuery } from '../api.js'
import {
  PageHead, SearchBox, SelectBox, Pill, Button, StatCard, Panel,
  Pagination, Modal, Toast, LoadingState, EmptyState,
} from '../components/ui.jsx'

const PAGE_SIZE = 20
const TRIGGERS = [
  { value: 'schedule', label: '定时巡检' },
  { value: 'manual', label: '手动巡检' },
  { value: 'diff', label: '差异模式' },
]
const STATUSES = [
  { value: 'done', label: '完成' },
  { value: 'failed', label: '失败' },
  { value: 'running', label: '进行中' },
]
const TRIGGER_LABEL = { schedule: '定时', manual: '手动', diff: '差异' }

function duration(ms) {
  if (!ms && ms !== 0) return '—'
  if (ms < 1000) return `${ms}ms`
  return `${(ms / 1000).toFixed(1)}s`
}

export default function Runs() {
  const [q, setQ] = useState('')
  const [trigger, setTrigger] = useState('')
  const [status, setStatus] = useState('')
  const [page, setPage] = useState(1)
  const [detail, setDetail] = useState(null)
  const [toast, setToast] = useState('')

  const { data, error, loading, reload } = useQuery(
    () => api.get(`/collect-runs${qs({ q, trigger, status, page, pageSize: PAGE_SIZE })}`),
    [q, trigger, status, page], { interval: 10000 }
  )

  const items = data?.items || []
  const summary = data?.summary || {}
  const sources = detail?.sources || {}
  const sourceRows = Object.entries(sources).sort((a, b) => b[1] - a[1])

  return (
    <>
      <PageHead
        code="COLLECTOR / RUN HISTORY"
        title="巡检历史"
        subtitle="每次采集的耗时、发现量与各阶段过滤结果"
        actions={<Button onClick={reload} disabled={loading}>↻ 刷新</Button>}
      />
      {error && <p className="form-error" role="alert">加载失败：{error}</p>}

      <div className="stat-grid">
        <StatCard code="TOTAL RUNS" label="巡检次数" value={summary.total ?? '—'} />
        <StatCard code="FOUND" label="累计发现候选" value={summary.found ?? '—'} tone="accent" />
        <StatCard code="PUSHED" label="累计推送" value={summary.pushed ?? '—'} />
        <StatCard code="FAILED" label="失败次数" value={summary.failed ?? '—'} tone={summary.failed ? 'warn' : 'default'} />
      </div>

      <div className="console-table-wrap">
        <div className="filter-toolbar">
          <SearchBox value={q} onChange={setQ} placeholder="搜索记录编号 / 错误 / 来源" className="toolbar-search" />
          <SelectBox value={trigger} onChange={setTrigger} options={TRIGGERS} placeholder="全部触发方式" />
          <SelectBox value={status} onChange={setStatus} options={STATUSES} placeholder="全部状态" />
        </div>

        <div className="table-wrap">
          <table className="vuln-table console-table runs-table">
            <thead>
              <tr>
                <th>#</th>
                <th>触发</th>
                <th>状态</th>
                <th>开始时间</th>
                <th>耗时</th>
                <th>候选</th>
                <th>推送</th>
                <th>重复跳过</th>
                <th>已推送跳过</th>
                <th>过滤跳过</th>
                <th>失败</th>
                <th aria-label="详情" />
              </tr>
            </thead>
            <tbody>
              {items.map((r) => (
                <tr key={r.id} className="vuln-row" onClick={() => setDetail(r)}>
                  <td className="mono">{r.id}</td>
                  <td><Pill tone={r.trigger === 'manual' ? 'accent' : 'muted'}>{TRIGGER_LABEL[r.trigger] || r.trigger}</Pill></td>
                  <td><Pill tone={r.status === 'done' ? 'ok' : r.status === 'failed' ? 'danger' : 'accent'}>{r.status === 'done' ? '完成' : r.status === 'failed' ? '失败' : '进行中'}</Pill></td>
                  <td className="mono">{r.started_at || '—'}</td>
                  <td className="mono">{duration(r.duration_ms)}</td>
                  <td className="mono">{r.found}</td>
                  <td className="mono">{r.pushed}</td>
                  <td className="mono">{r.skipped_duplicate}</td>
                  <td className="mono">{r.skipped_pushed}</td>
                  <td className="mono">{r.skipped_filtered}</td>
                  <td className="mono">{r.push_failed}</td>
                  <td className="mono">›</td>
                </tr>
              ))}
            </tbody>
          </table>
          {loading && <LoadingState />}
          {!loading && !items.length && !error && <EmptyState text="暂无巡检记录，启动采集器后将自动记录" />}
        </div>

        <Pagination page={page} pageSize={PAGE_SIZE} total={data?.total || 0} onPage={setPage} />
      </div>

      {detail && (
        <Modal
          title={`巡检记录 #${detail.id}`}
          subtitle={`${TRIGGER_LABEL[detail.trigger] || detail.trigger} · ${detail.started_at} · ${duration(detail.duration_ms)}`}
          onClose={() => setDetail(null)}
          footer={<Button onClick={() => setDetail(null)}>关闭</Button>}
          wide
        >
          <div className="runs-detail-grid">
            <Panel title="数量明细" code="COUNTS">
              <dl className="detail-list mono">
                <div><dt>发现候选</dt><dd>{detail.found}</dd></div>
                <div><dt>成功推送</dt><dd>{detail.pushed}</dd></div>
                <div><dt>重复源跳过</dt><dd>{detail.skipped_duplicate}</dd></div>
                <div><dt>已推送跳过</dt><dd>{detail.skipped_pushed}</dd></div>
                <div><dt>过滤规则跳过</dt><dd>{detail.skipped_filtered}</dd></div>
                <div><dt>推送失败</dt><dd>{detail.push_failed}</dd></div>
                <div><dt>本地漏洞总数</dt><dd>{detail.vuln_count}</dd></div>
                <div><dt>关联命令</dt><dd>{detail.command_id || '—'}</dd></div>
              </dl>
            </Panel>
            <Panel title="来源分布" code="SOURCES">
              {sourceRows.length ? (
                <ul className="runs-source-list mono">
                  {sourceRows.map(([name, n]) => (
                    <li key={name}><span>{name}</span><strong>{n}</strong></li>
                  ))}
                </ul>
              ) : <p className="panel-empty mono">无来源明细</p>}
            </Panel>
          </div>
          {detail.error && <p className="runtime-error mono">{detail.error}</p>}
        </Modal>
      )}
      <Toast message={toast} onClose={() => setToast('')} />
    </>
  )
}

import { useEffect, useState } from 'react'
import { api, download, qs, useQuery } from '../api.js'
import {
  PageHead, SearchBox, SelectBox, Switch, Button, Pill,
  Pagination, LoadingState, EmptyState, Toast,
} from '../components/ui.jsx'

const PAGE_SIZE = 50
const LEVELS = ['error', 'warn', 'info', 'debug']

function levelTone(level) {
  if (level === 'error' || level === 'fatal' || level === 'panic') return 'danger'
  if (level === 'warn') return 'warning'
  if (level === 'debug') return 'muted'
  return 'accent'
}

export default function Logs() {
  const [q, setQ] = useState('')
  const [level, setLevel] = useState('')
  const [page, setPage] = useState(1)
  const [auto, setAuto] = useState(false)
  const [toast, setToast] = useState('')
  const [exporting, setExporting] = useState(false)

  useEffect(() => { setPage(1) }, [q, level])

  const exportLogs = async () => {
    setExporting(true)
    try {
      const name = await download(`/logs/export${qs({ q, level })}`, 'watchvuln-logs.json')
      setToast(`已导出 ${name}`)
    } catch (err) {
      setToast(`导出失败：${err.message}`)
    } finally {
      setExporting(false)
    }
  }

  const { data, error, loading, reload } = useQuery(
    () => api.get(`/logs${qs({ q, level, page, pageSize: PAGE_SIZE })}`),
    [q, level, page],
    { interval: auto ? 3000 : 0 }
  )

  const items = data?.items || []
  const total = data?.total || 0

  return (
    <>
      <PageHead
        code="LOG CENTER / COLLECTOR OUTPUT"
        title="日志中心"
        subtitle="Go 采集器的实时运行日志，自动镜像入库，支持搜索与等级筛选"
        actions={(
          <>
            <Button onClick={exportLogs} disabled={exporting}>{exporting ? '导出中…' : '↓ 导出 JSON'}</Button>
            <Button onClick={() => { reload(); setToast('日志已刷新') }} disabled={loading}>↻ 刷新</Button>
          </>
        )}
      />
      {error && <p className="form-error" role="alert">加载失败：{error}</p>}

      <div className="console-table-wrap">
        <div className="filter-toolbar">
          <SearchBox value={q} onChange={setQ} placeholder="搜索日志内容" className="toolbar-search" />
          <SelectBox value={level} onChange={setLevel} options={LEVELS} placeholder="全部等级" />
          <label className="auto-toggle mono">
            <Switch checked={auto} onChange={setAuto} /> 自动刷新 3s
          </label>
          <span className="filter-summon mono">{total} 条日志</span>
        </div>

        <div className="table-wrap log-table-wrap">
          <table className="vuln-table console-table log-table">
            <thead>
              <tr>
                <th className="col-time">时间</th>
                <th className="col-sev">等级</th>
                <th className="col-title">日志内容</th>
              </tr>
            </thead>
            <tbody>
              {items.map((l) => (
                <tr key={l.id} className="vuln-row log-row">
                  <td className="col-time mono">{l.created_at}</td>
                  <td className="col-sev"><Pill tone={levelTone(l.level)}>{l.level}</Pill></td>
                  <td className="col-title"><span className="log-message mono" title={l.message}>{l.message}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
          {loading && <LoadingState />}
          {!loading && !items.length && !error && (
            <EmptyState text="暂无日志。启动 watchvuln.exe 后，新的运行日志会自动出现在这里" />
          )}
        </div>
        <Pagination page={page} pageSize={PAGE_SIZE} total={total} onPage={setPage} />
      </div>
      <Toast message={toast} onClose={() => setToast('')} />
    </>
  )
}

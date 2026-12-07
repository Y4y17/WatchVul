import { useEffect, useState } from 'react'
import { api, qs, useQuery } from '../api.js'
import {
  PageHead, SearchBox, SelectBox, SeverityBadge, Pill,
  Pagination, Button, Toast, LoadingState, EmptyState,
} from '../components/ui.jsx'
import { truncate } from '../utils.js'

const PAGE_SIZE = 20
const SEVERITIES = ['严重', '高危', '中危', '低危']
const STATUSES = ['success', 'failed']
const CHANNELS = [
  '钉钉', '飞书', '企业微信', '蓝信', 'Webhook', 'Bark', 'Server酱',
  'PushPlus', 'WPush', 'Telegram', 'Slack', '长亭内部',
]

export default function Pushes() {
  const [q, setQ] = useState('')
  const [severity, setSeverity] = useState('')
  const [status, setStatus] = useState('')
  const [channel, setChannel] = useState('')
  const [mode, setMode] = useState('real')
  const [page, setPage] = useState(1)
  const [toast, setToast] = useState('')

  useEffect(() => { setPage(1) }, [q, severity, status, channel, mode])

  const { data, error, loading, reload } = useQuery(
    () => api.get(`/pushes${qs({ q, severity, status, channel, mode, page, pageSize: PAGE_SIZE })}`),
    [q, severity, status, channel, mode, page]
  )

  const items = data?.items || []
  const total = data?.total || 0
  const legacy = !!data?.legacy

  return (
    <>
      <PageHead
        code="PUSH LOG / DELIVERY HISTORY"
        title="推送记录"
        subtitle="逐渠道记录真实送达结果、耗时与失败原因"
        actions={<Button onClick={() => { reload(); setToast('记录已刷新') }} disabled={loading}>↻ 刷新</Button>}
      />
      {error && <p className="form-error" role="alert">加载失败：{error}</p>}

      {legacy && (
        <p className="notice-line mono">
          当前展示的是历史推断记录（依据漏洞库的 pushed 标记），不含渠道与失败详情。
          启动支持 Web 桥接的 watchvuln.exe 后，新的推送会生成真实记录。
          <button className="inline-link" onClick={() => setMode('legacy')}>查看历史记录</button>
        </p>
      )}
      {!legacy && data?.total === 0 && (
        <p className="notice-line mono">
          暂无真实推送记录。可切换到
          <button className="inline-link" onClick={() => setMode('legacy')}>历史推断记录</button>
        </p>
      )}

      <div className="console-table-wrap">
        <div className="filter-toolbar">
          <SearchBox value={q} onChange={setQ} placeholder="搜索标题 / CVE / 渠道 / 错误" className="toolbar-search" />
          <SelectBox value={severity} onChange={setSeverity} options={SEVERITIES} placeholder="全部等级" />
          <SelectBox value={status} onChange={setStatus} options={STATUSES} placeholder="全部状态" />
          <SelectBox value={channel} onChange={setChannel} options={CHANNELS} placeholder="全部渠道" />
          <SelectBox
            value={mode}
            onChange={setMode}
            options={[{ value: 'real', label: '真实记录' }, { value: 'legacy', label: '历史推断' }]}
            placeholder="记录类型"
          />
          <span className="filter-summon mono">{total} 条记录</span>
        </div>

        <div className="table-wrap">
          <table className="vuln-table console-table push-table">
            <thead>
              <tr>
                <th className="col-time">推送时间</th>
                <th className="col-sev">等级</th>
                <th className="col-title">漏洞标题</th>
                <th className="col-cve">CVE</th>
                <th className="col-source">渠道</th>
                <th className="col-status">结果</th>
                <th className="col-duration">耗时</th>
                <th className="col-error">错误</th>
              </tr>
            </thead>
            <tbody>
              {items.map((v) => (
                <tr key={v.id} className="vuln-row">
                  <td className="col-time mono">{v.pushed_at || '—'}</td>
                  <td className="col-sev"><SeverityBadge severity={v.severity} /></td>
                  <td className="col-title"><span className="vuln-title" title={v.title}>{truncate(v.title, 56)}</span></td>
                  <td className="col-cve mono">{v.cve || '—'}</td>
                  <td className="col-source"><Pill tone="accent">{v.channel || '—'}</Pill></td>
                  <td className="col-status">
                    <Pill tone={v.status === 'success' ? 'accent' : 'danger'}>
                      {v.status === 'success' ? '成功' : '失败'}
                    </Pill>
                  </td>
                  <td className="col-duration mono">{v.duration_ms ? `${v.duration_ms}ms` : '—'}</td>
                  <td className="col-error mono"><span title={v.error}>{truncate(v.error || '—', 34)}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
          {loading && <LoadingState />}
          {!loading && !items.length && !error && <EmptyState text="没有匹配的推送记录" />}
        </div>
        <Pagination page={page} pageSize={PAGE_SIZE} total={total} onPage={setPage} />
      </div>
      <Toast message={toast} onClose={() => setToast('')} />
    </>
  )
}

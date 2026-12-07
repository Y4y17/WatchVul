import { useEffect, useState } from 'react'
import { api, download, qs, useQuery } from '../api.js'
import {
  PageHead, SearchBox, SelectBox, Button, Pill, Pagination,
  LoadingState, EmptyState, Panel, Toast,
} from '../components/ui.jsx'

const PAGE_SIZE = 20

const ACTION_LABELS = {
  login: '登录', logout: '退出', 'password.change': '修改密码',
  'vuln.meta': '漏洞处置', 'source.toggle': '数据源开关', 'source.sync': '数据源同步',
  'user.create': '创建用户', 'user.update': '更新用户', 'user.delete': '删除用户',
  'user.reset-password': '重置密码', 'settings.update': '修改配置',
}

export default function Audit({ user }) {
  const isAdmin = user.role === 'admin'
  const [q, setQ] = useState('')
  const [action, setAction] = useState('')
  const [page, setPage] = useState(1)
  const [toast, setToast] = useState('')

  useEffect(() => { setPage(1) }, [q, action])

  const { data: retention, reload: reloadRetention } = useQuery(() => api.get('/system/audit-retention'), [])
  const { data: actionData } = useQuery(() => api.get('/actions'), [])
  const { data, error, loading, reload } = useQuery(
    () => api.get(`/audit${qs({ q, action, page, pageSize: PAGE_SIZE })}`),
    [q, action, page]
  )

  const items = data?.items || []
  const total = data?.total || 0
  const actions = (actionData?.items || []).map((a) => ({ value: a, label: ACTION_LABELS[a] || a }))

  const exportCsv = async () => {
    try {
      const name = await download(`/audit/export${qs({ q, action })}`)
      setToast(`已导出：${name}`)
    } catch (e) {
      setToast(`导出失败：${e.message}`)
    }
  }

  const prune = async () => {
    try {
      const r = await api.post('/system/audit-retention/prune', {})
      setToast(`已清理 ${r.removed} 条过期日志`)
      reloadRetention()
      reload()
    } catch (e) {
      setToast(`清理失败：${e.message}`)
    }
  }

  return (
    <>
      <PageHead
        code="AUDIT TRAIL / ACTIVITY"
        title="审计日志"
        subtitle="记录登录、配置变更、用户管理与漏洞处置等敏感操作"
        actions={
          <>
            <Button onClick={exportCsv}>↓ 导出 CSV</Button>
            <Button onClick={reload} disabled={loading}>↻ 刷新</Button>
          </>
        }
      />
      {error && <p className="form-error" role="alert">加载失败：{error}</p>}

      <div className="console-table-wrap">
        <div className="filter-toolbar">
          <SearchBox value={q} onChange={setQ} placeholder="搜索用户 / 操作 / 对象 / 详情" className="toolbar-search" />
          <SelectBox value={action} onChange={setAction} options={actions} placeholder="全部操作" />
          <span className="filter-summon mono">{total} 条记录</span>
        </div>

        <div className="table-wrap">
          <table className="vuln-table console-table">
            <thead>
              <tr>
                <th className="col-time">时间</th>
                <th className="col-user">操作人</th>
                <th className="col-action">操作</th>
                <th className="col-title">对象</th>
                <th className="col-detail">详情</th>
                <th className="col-source">来源 IP</th>
              </tr>
            </thead>
            <tbody>
              {items.map((r) => (
                <tr key={r.id} className="vuln-row">
                  <td className="col-time mono">{r.created_at}</td>
                  <td className="col-user mono">{r.username}</td>
                  <td className="col-action"><Pill tone={r.action.includes('delete') || r.action.includes('reset') ? 'warn' : 'muted'}>{ACTION_LABELS[r.action] || r.action}</Pill></td>
                  <td className="col-title mono">{r.target || '—'}</td>
                  <td className="col-detail">{r.detail || '—'}</td>
                  <td className="col-source mono">{r.ip || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {loading && <LoadingState />}
          {!loading && !items.length && !error && <EmptyState text="没有匹配的审计记录" />}
        </div>
        <Pagination page={page} pageSize={PAGE_SIZE} total={total} onPage={setPage} />
      </div>

      <Panel title="保留策略" code="RETENTION">
        <div className="filter-toolbar">
          <dl className="detail-list mono audit-retention">
            <div><dt>保留天数</dt><dd>{retention?.keep_days ? `${retention.keep_days} 天` : '永久保留'}</dd></div>
            <div><dt>当前记录</dt><dd>{retention?.count ?? '—'} 条</dd></div>
            <div><dt>最早记录</dt><dd>{retention?.oldest || '—'}</dd></div>
          </dl>
          <Button onClick={prune} disabled={!isAdmin || !retention?.keep_days}>立即清理过期日志</Button>
        </div>
        <p className="panel-hint mono">通过环境变量 WV_AUDIT_KEEP_DAYS 调整，设为 0 表示永久保留；API 启动时与每 24 小时自动清理一次。</p>
      </Panel>
      <Toast message={toast} onClose={() => setToast('')} />
    </>
  )
}

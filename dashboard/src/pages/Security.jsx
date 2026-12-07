import { useState } from 'react'
import { api, useQuery } from '../api.js'
import {
  PageHead, SearchBox, SelectBox, Button, Pill, Modal,
  LoadingState, EmptyState, Toast, Panel, StatCard,
} from '../components/ui.jsx'

const SCOPE_OPTIONS = [
  { value: 'self', label: '仅我的会话' },
  { value: 'all', label: '全部会话' },
]

export default function Security({ user }) {
  const isAdmin = user.role === 'admin'
  const [scope, setScope] = useState(isAdmin ? 'all' : 'self')
  const [sessionQuery, setSessionQuery] = useState('')
  const [attemptQuery, setAttemptQuery] = useState('')
  const [modal, setModal] = useState(null)
  const [busy, setBusy] = useState(false)
  const [toast, setToast] = useState('')

  const sessionsQuery = useQuery(
    () => api.get(`/auth/sessions?all=${scope === 'all' && isAdmin ? 1 : 0}`),
    [scope]
  )
  const attemptsQuery = useQuery(
    () => (isAdmin ? api.get('/security/login-attempts') : Promise.resolve({ items: [] })),
    []
  )

  const sessions = (sessionsQuery.data?.items || []).filter((s) => {
    const q = sessionQuery.trim().toLowerCase()
    return !q || [s.username, s.display_name, s.ip, s.user_agent, s.role_label]
      .some((v) => String(v || '').toLowerCase().includes(q))
  })
  const attempts = (attemptsQuery.data?.items || []).filter((a) => {
    const q = attemptQuery.trim().toLowerCase()
    return !q || `${a.username} ${a.ip} ${a.kind}`.toLowerCase().includes(q)
  })
  const policy = sessionsQuery.data?.policy || attemptsQuery.data?.policy || {
    window_minutes: 15, user_max_failures: 5, user_lock_minutes: 15,
    ip_max_failures: 20, ip_lock_minutes: 30,
  }
  const currentCount = (sessionsQuery.data?.items || []).filter((s) => s.current).length
  const activeCount = (sessionsQuery.data?.items || []).filter((s) => !s.expired).length

  const confirmAction = async () => {
    setBusy(true)
    try {
      if (modal.type === 'revoke') {
        const current = modal.target.current
        await api.del(`/auth/sessions/${encodeURIComponent(modal.target.id)}`)
        setToast(current ? '当前会话已吊销，正在退出…' : '会话已吊销')
        sessionsQuery.reload()
        if (current) setTimeout(() => window.location.reload(), 600)
      } else if (modal.type === 'revoke-others') {
        const r = await api.del('/auth/sessions')
        setToast(`已吊销 ${r.revoked} 个其它会话`)
        sessionsQuery.reload()
      } else if (modal.type === 'unlock') {
        await api.del(`/security/login-attempts/${encodeURIComponent(modal.target.bucket)}`)
        setToast('登录限制已解除')
        attemptsQuery.reload()
      }
      setModal(null)
    } catch (e) {
      setToast(`操作失败：${e.message}`)
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <PageHead
        code="SECURITY / SESSIONS"
        title="安全中心"
        subtitle="登录限速与会话治理 · 可查看登录来源并吊销可疑会话"
        actions={<Button onClick={() => { sessionsQuery.reload(); attemptsQuery.reload() }}>刷新</Button>}
      />

      <div className="stat-grid">
        <StatCard code="POLICY / USER" label={`账号：${policy.user_max_failures} 次 / ${policy.window_minutes} 分钟`} value="账号限速" tone="accent" />
        <StatCard code="POLICY / IP" label={`IP：${policy.ip_max_failures} 次 / ${policy.window_minutes} 分钟`} value="来源限速" tone="warn" />
        <StatCard code="SESSIONS / ACTIVE" label="有效会话" value={activeCount} tone="ok" />
        <StatCard code="SESSIONS / CURRENT" label="当前会话" value={currentCount} tone="default" />
      </div>

      <Panel title="会话列表" code="ACTIVE SESSIONS">
        <div className="filter-toolbar">
          <SearchBox value={sessionQuery} onChange={setSessionQuery} placeholder="搜索账号 / IP / 浏览器" className="toolbar-search" />
          {isAdmin && <SelectBox value={scope} onChange={setScope} options={SCOPE_OPTIONS} placeholder="会话范围" />}
          <span className="filter-summon mono">{sessions.length} 个会话</span>
          <Button onClick={() => setModal({ type: 'revoke-others' })}>吊销其它会话</Button>
        </div>
        <div className="table-wrap">
          <table className="vuln-table console-table">
            <thead>
              <tr>
                <th className="col-user">账号</th>
                <th>来源 IP</th>
                <th className="col-title">客户端</th>
                <th className="col-time">登录时间</th>
                <th className="col-time">最近活动</th>
                <th className="col-time">过期时间</th>
                <th className="col-status">状态</th>
                <th className="col-actions">操作</th>
              </tr>
            </thead>
            <tbody>
              {sessions.map((s) => (
                <tr key={s.id} className="vuln-row">
                  <td className="col-user mono">
                    {s.username}
                    {s.current && <span className="session-current mono">当前</span>}
                  </td>
                  <td className="mono">{s.ip}</td>
                  <td className="col-title" title={s.user_agent}>{s.user_agent}</td>
                  <td className="col-time mono">{s.created_at}</td>
                  <td className="col-time mono">{s.last_seen_at}</td>
                  <td className="col-time mono">{s.expires_at}</td>
                  <td className="col-status">
                    <Pill tone={s.expired ? 'muted' : 'ok'}>{s.expired ? '已过期' : '有效'}</Pill>
                  </td>
                  <td className="col-actions">
                    <span className="row-actions">
                      <button
                        className="is-danger"
                        onClick={() => setModal({ type: 'revoke', target: s })}
                        disabled={s.expired}
                      >吊销</button>
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {sessionsQuery.loading && <LoadingState />}
          {!sessionsQuery.loading && !sessions.length && !sessionsQuery.error && <EmptyState text="没有匹配的会话" />}
        </div>
        {sessionsQuery.error && <p className="form-error" role="alert">会话加载失败：{sessionsQuery.error}</p>}
      </Panel>

      {isAdmin && (
        <Panel title="登录防护" code="LOGIN THROTTLE">
          <p className="panel-description">
            连续失败达到账号阈值（{policy.user_max_failures} 次）锁定 {policy.user_lock_minutes} 分钟；
            同一 IP 达到 {policy.ip_max_failures} 次锁定 {policy.ip_lock_minutes} 分钟。登录成功后自动清零。
          </p>
          <div className="filter-toolbar">
            <SearchBox value={attemptQuery} onChange={setAttemptQuery} placeholder="搜索账号 / IP / 类型" className="toolbar-search" />
            <span className="filter-summon mono">{attempts.length} 条记录</span>
          </div>
          <div className="table-wrap">
            <table className="vuln-table console-table">
              <thead>
                <tr>
                  <th className="col-user">类型</th>
                  <th className="col-user">账号</th>
                  <th>来源 IP</th>
                  <th className="col-status">失败次数</th>
                  <th className="col-time">最近失败</th>
                  <th className="col-status">状态</th>
                  <th className="col-actions">操作</th>
                </tr>
              </thead>
              <tbody>
                {attempts.map((a) => (
                  <tr key={a.bucket} className="vuln-row">
                    <td className="col-user mono">{a.kind === 'user' ? '账号+IP' : '来源 IP'}</td>
                    <td className="col-user mono">{a.username || '—'}</td>
                    <td className="mono">{a.ip || '—'}</td>
                    <td className="col-status mono">{a.failures}</td>
                    <td className="col-time mono">{a.last_failed_at}</td>
                    <td className="col-status">
                      <Pill tone={a.locked ? 'warn' : 'muted'}>
                        {a.locked ? `锁定 ${a.retry_after}s` : '计数中'}
                      </Pill>
                    </td>
                    <td className="col-actions">
                      <span className="row-actions">
                        <button onClick={() => setModal({ type: 'unlock', target: a })}>解除</button>
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {attemptsQuery.loading && <LoadingState />}
            {!attemptsQuery.loading && !attempts.length && !attemptsQuery.error && <EmptyState text="当前没有登录失败记录" />}
          </div>
        </Panel>
      )}

      {modal && (
        <Modal
          title={
            { revoke: '吊销会话', 'revoke-others': '吊销其它会话', unlock: '解除登录限制' }[modal.type]
          }
          subtitle="SECURITY / CONFIRM"
          onClose={() => setModal(null)}
          footer={
            <>
              <Button onClick={() => setModal(null)}>取消</Button>
              <Button variant="danger" onClick={confirmAction} disabled={busy}>
                {busy ? '处理中…' : '确认'}
              </Button>
            </>
          }
        >
          {modal.type === 'revoke' && (
            <p className="modal-note">
              确定吊销账号 <strong>{modal.target.username}</strong> 来自 <strong>{modal.target.ip}</strong> 的会话？
              {modal.target.current && ' 这是当前会话，吊销后需要重新登录。'}
            </p>
          )}
          {modal.type === 'revoke-others' && (
            <p className="modal-note">将吊销除当前会话外的所有会话，其他设备需要重新登录。</p>
          )}
          {modal.type === 'unlock' && (
            <p className="modal-note">
              确定清除 <strong>{modal.target.username || modal.target.ip}</strong> 的失败计数与锁定状态？
            </p>
          )}
        </Modal>
      )}
      <Toast message={toast} onClose={() => setToast('')} />
    </>
  )
}

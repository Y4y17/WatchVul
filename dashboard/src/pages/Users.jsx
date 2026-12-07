import { useState } from 'react'
import { api, qs, useQuery } from '../api.js'
import {
  PageHead, SearchBox, SelectBox, Button, Pill, Modal, Field, TextInput,
  Pagination, Toast, LoadingState, EmptyState,
} from '../components/ui.jsx'
import { shortTime } from '../utils.js'

const PAGE_SIZE = 20
const ROLE_OPTIONS = [
  { value: 'admin', label: '管理员' },
  { value: 'operator', label: '操作员' },
  { value: 'viewer', label: '只读' },
]
const STATUS_OPTIONS = [
  { value: 'active', label: '启用' },
  { value: 'disabled', label: '禁用' },
]

const emptyForm = { username: '', password: '', display_name: '', role: 'viewer', status: 'active' }

export default function Users({ user }) {
  const isAdmin = user.role === 'admin'
  const [q, setQ] = useState('')
  const [role, setRole] = useState('')
  const [status, setStatus] = useState('')
  const [page, setPage] = useState(1)
  const [modal, setModal] = useState(null)
  const [form, setForm] = useState(emptyForm)
  const [busy, setBusy] = useState(false)
  const [toast, setToast] = useState('')

  const { data, error, loading, reload } = useQuery(
    () => api.get(`/users${qs({ q, role, status, page, pageSize: PAGE_SIZE })}`),
    [q, role, status, page]
  )

  const openCreate = () => { setForm({ ...emptyForm }); setModal({ type: 'create' }) }
  const openEdit = (u) => {
    setForm({ username: u.username, password: '', display_name: u.display_name, role: u.role, status: u.status })
    setModal({ type: 'edit', target: u })
  }
  const openPassword = (u) => {
    setForm({ ...emptyForm, username: u.username })
    setModal({ type: 'password', target: u })
  }
  const openDelete = (u) => setModal({ type: 'delete', target: u })

  const submit = async () => {
    setBusy(true)
    try {
      if (modal.type === 'create') {
        await api.post('/users', { username: form.username, password: form.password, display_name: form.display_name, role: form.role })
        setToast('用户已创建')
      } else if (modal.type === 'edit') {
        await api.patch(`/users/${modal.target.id}`, { display_name: form.display_name, role: form.role, status: form.status })
        setToast('用户信息已更新')
      } else if (modal.type === 'password') {
        await api.post(`/users/${modal.target.id}/reset-password`, { password: form.password })
        setToast('密码已重置，该用户的会话已失效')
      } else if (modal.type === 'delete') {
        await api.del(`/users/${modal.target.id}`)
        setToast('用户已删除')
      }
      setModal(null)
      reload()
    } catch (e) {
      setToast(`操作失败：${e.message}`)
    } finally {
      setBusy(false)
    }
  }

  const changeOwnPassword = () => {
    setForm({ ...emptyForm, password: '' })
    setModal({ type: 'own-password' })
  }

  const saveOwnPassword = async () => {
    setBusy(true)
    try {
      await api.post('/auth/change-password', { old_password: form.old_password, new_password: form.password })
      setModal(null)
      setToast('密码已修改，请重新登录')
      window.location.hash = '/'
      window.location.reload()
    } catch (e) {
      setToast(`修改失败：${e.message}`)
    } finally {
      setBusy(false)
    }
  }

  const items = data?.items || []
  const total = data?.total || 0

  return (
    <>
      <PageHead
        code="USERS / ACCESS CONTROL"
        title="用户管理"
        subtitle="账号、角色与访问权限 · 管理员 / 操作员 / 只读"
        actions={
          <>
            <Button onClick={changeOwnPassword}>修改我的密码</Button>
            {isAdmin && <Button variant="accent" onClick={openCreate}>+ 新建用户</Button>}
          </>
        }
      />
      {error && <p className="form-error" role="alert">加载失败：{error}</p>}

      <div className="console-table-wrap">
        <div className="filter-toolbar">
          <SearchBox value={q} onChange={setQ} placeholder="搜索用户名 / 显示名" className="toolbar-search" />
          <SelectBox value={role} onChange={setRole} options={ROLE_OPTIONS} placeholder="全部角色" />
          <SelectBox value={status} onChange={setStatus} options={STATUS_OPTIONS} placeholder="全部状态" />
          <span className="filter-summon mono">{total} 个账号</span>
        </div>

        <div className="table-wrap">
          <table className="vuln-table console-table">
            <thead>
              <tr>
                <th className="col-user">用户名</th>
                <th className="col-title">显示名称</th>
                <th className="col-role">角色</th>
                <th className="col-status">状态</th>
                <th className="col-time">最近登录</th>
                <th className="col-time">创建时间</th>
                <th className="col-actions">操作</th>
              </tr>
            </thead>
            <tbody>
              {items.map((u) => (
                <tr key={u.id} className="vuln-row">
                  <td className="col-user mono">{u.username}</td>
                  <td className="col-title">{u.display_name || '—'}</td>
                  <td className="col-role"><Pill tone={u.role === 'admin' ? 'accent' : u.role === 'operator' ? 'warn' : 'muted'}>{u.role_label}</Pill></td>
                  <td className="col-status"><Pill tone={u.status === 'active' ? 'ok' : 'muted'}>{u.status === 'active' ? '启用' : '禁用'}</Pill></td>
                  <td className="col-time mono">{u.last_login_at ? shortTime(u.last_login_at) : '从未登录'}</td>
                  <td className="col-time mono">{shortTime(u.created_at)}</td>
                  <td className="col-actions">
                    {isAdmin && (
                      <span className="row-actions">
                        <button onClick={() => openEdit(u)}>编辑</button>
                        <button onClick={() => openPassword(u)}>重置密码</button>
                        <button className="is-danger" onClick={() => openDelete(u)} disabled={u.id === user.id}>删除</button>
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {loading && <LoadingState />}
          {!loading && !items.length && !error && <EmptyState text="没有匹配的用户" />}
        </div>
        <Pagination page={page} pageSize={PAGE_SIZE} total={total} onPage={setPage} />
      </div>

      {modal && (
        <Modal
          title={
            { create: '新建用户', edit: '编辑用户', password: '重置密码', delete: '删除用户', 'own-password': '修改我的密码' }[modal.type]
          }
          subtitle={modal.target ? `USER · ${modal.target.username}` : 'ACCESS CONTROL'}
          onClose={() => setModal(null)}
          footer={
            <>
              <Button onClick={() => setModal(null)}>取消</Button>
              <Button variant={modal.type === 'delete' ? 'danger' : 'accent'} onClick={modal.type === 'own-password' ? saveOwnPassword : submit} disabled={busy}>
                {busy ? '处理中…' : modal.type === 'delete' ? '确认删除' : '保存'}
              </Button>
            </>
          }
        >
          {modal.type === 'create' && (
            <>
              <Field label="用户名"><TextInput value={form.username} onChange={(v) => setForm({ ...form, username: v })} placeholder="字母、数字、_ . -，2-32 位" /></Field>
              <Field label="初始密码"><TextInput type="password" value={form.password} onChange={(v) => setForm({ ...form, password: v })} placeholder="至少 6 位" /></Field>
              <Field label="显示名称"><TextInput value={form.display_name} onChange={(v) => setForm({ ...form, display_name: v })} placeholder="如：安全运营组" /></Field>
              <Field label="角色">
                <select className="form-input" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
                  {ROLE_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
                </select>
              </Field>
            </>
          )}
          {modal.type === 'edit' && (
            <>
              <Field label="显示名称"><TextInput value={form.display_name} onChange={(v) => setForm({ ...form, display_name: v })} /></Field>
              <Field label="角色">
                <select className="form-input" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
                  {ROLE_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
                </select>
              </Field>
              <Field label="状态">
                <select className="form-input" value={form.status} onChange={(e) => setForm({ ...form, status: e.target.value })}>
                  {STATUS_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
                </select>
              </Field>
            </>
          )}
          {(modal.type === 'password' || modal.type === 'own-password') && (
            <>
              {modal.type === 'own-password' && (
                <Field label="原密码"><TextInput type="password" value={form.old_password || ''} onChange={(v) => setForm({ ...form, old_password: v })} /></Field>
              )}
              <Field label="新密码"><TextInput type="password" value={form.password} onChange={(v) => setForm({ ...form, password: v })} placeholder="至少 6 位" /></Field>
              <p className="modal-note mono">密码修改后相关会话将失效，需重新登录。</p>
            </>
          )}
          {modal.type === 'delete' && (
            <p className="modal-note">确定删除用户 <strong>{modal.target.username}</strong>？此操作不可撤销。</p>
          )}
        </Modal>
      )}
      <Toast message={toast} onClose={() => setToast('')} />
    </>
  )
}

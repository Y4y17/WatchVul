import { useState } from 'react'
import { api, useQuery } from '../api.js'
import {
  PageHead, SearchBox, Switch, Button, Pill, Toast, EmptyState, LoadingState,
} from '../components/ui.jsx'

export default function Sources({ user }) {
  const canWrite = user.role === 'admin' || user.role === 'operator'
  const { data, loading, error, reload } = useQuery(() => api.get('/sources'), [])
  const [q, setQ] = useState('')
  const [toast, setToast] = useState('')
  const [busy, setBusy] = useState(false)

  const items = (data?.items || []).filter(
    (s) => !q || s.name.toLowerCase().includes(q.toLowerCase()) || s.label.includes(q)
  )
  const enabledCount = (data?.items || []).filter((s) => s.enabled).length

  const toggle = async (s) => {
    setBusy(true)
    try {
      await api.patch(`/sources/${s.id}`, { enabled: !s.enabled })
      setToast(`${s.label} 已${s.enabled ? '停用' : '启用'}，配置已热加载，下一次巡检生效`)
      reload()
    } catch (e) {
      setToast(`操作失败：${e.message}`)
    } finally {
      setBusy(false)
    }
  }

  const sync = async () => {
    setBusy(true)
    try {
      await api.post('/sources/sync')
      setToast('已按 config.yaml 同步数据源')
      reload()
    } catch (e) {
      setToast(`同步失败：${e.message}`)
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <PageHead
        code="SOURCES / COLLECTION CONFIG"
        title="数据源"
        subtitle={`当前启用 ${enabledCount} / ${data?.items?.length || 0} 个采集源 · 开关会写回 config.yaml`}
        actions={
          <>
            <Button onClick={sync} disabled={busy || !canWrite}>↻ 从配置同步</Button>
            <Button onClick={reload} disabled={loading}>刷新</Button>
          </>
        }
      />
      {error && <p className="form-error" role="alert">加载失败：{error}</p>}
      <p className="notice-line mono">✓ 配置变更自动热加载（约 2 秒内生效），无需重启采集器；实际采集在下一个巡检周期执行。</p>

      <div className="filter-toolbar compact">
        <SearchBox value={q} onChange={setQ} placeholder="搜索数据源名称" className="toolbar-search" />
        <span className="filter-summon mono">{items.length} 项</span>
      </div>

      {loading && <LoadingState />}
      {!loading && !items.length && <EmptyState text="没有匹配的数据源" />}

      <div className="source-grid">
        {items.map((s) => (
          <div className={`source-card ${s.enabled ? 'is-on' : ''}`} key={s.id}>
            <div className="source-card-top">
              <span className="source-card-icon mono">{s.name.slice(0, 2).toUpperCase()}</span>
              <Switch checked={s.enabled} onChange={() => toggle(s)} disabled={busy || !canWrite} />
            </div>
            <h3 className="source-card-name">{s.label}</h3>
            <p className="source-card-key mono">{s.name}</p>
            <div className="source-card-meta">
              <span className="mono">已入库 <strong>{s.count}</strong> 条</span>
              <Pill tone={s.in_config ? 'ok' : 'warn'}>{s.in_config ? '配置中' : '未配置'}</Pill>
            </div>
          </div>
        ))}
      </div>
      <Toast message={toast} onClose={() => setToast('')} />
    </>
  )
}

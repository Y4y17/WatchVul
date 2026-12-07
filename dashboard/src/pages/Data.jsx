import { useState } from 'react'
import { api, download, qs, useQuery } from '../api.js'
import {
  PageHead, Panel, Button, Pill, Modal, Field, TextInput, SelectBox, Toast,
  LoadingState, EmptyState,
} from '../components/ui.jsx'
import { formatBytes } from '../utils.js'

const SEVERITIES = ['严重', '高危', '中危', '低危']

export default function Data({ user }) {
  const isAdmin = user.role === 'admin'
  const { data, error, loading, reload } = useQuery(() => api.get('/backups'), [], { interval: 15000 })
  const { data: status } = useQuery(() => api.get('/collector/status'), [], { interval: 5000 })
  const { data: schema } = useQuery(() => api.get('/system/schema'), [])
  const { data: schedule, reload: reloadSchedule } = useQuery(() => api.get('/system/backup-schedule'), [])
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState('')
  const [severity, setSeverity] = useState('')
  const [restoring, setRestoring] = useState(null)
  const [toast, setToast] = useState('')

  const run = async (key, fn, success) => {
    setBusy(key)
    try {
      await fn()
      if (success) setToast(success)
      reload()
    } catch (e) {
      setToast(`操作失败：${e.message}`)
    } finally {
      setBusy('')
    }
  }

  const create = () => run('create', async () => {
    await api.post('/backups', { note })
    setNote('')
  }, '备份已创建')

  const runSchedule = () => run('auto', async () => {
    await api.post('/system/backup-schedule/run', {})
    reloadSchedule()
  }, '自动备份已执行')

  const restore = () => {
    const name = restoring.name
    setRestoring(null)
    run(`restore-${name}`, async () => {
      await api.post(`/backups/${name}/restore`, {})
    }, `已从 ${name} 恢复，恢复前的快照已保留`)
  }

  const items = data?.items || []
  const current = data?.current || {}

  return (
    <>
      <PageHead
        code="DATA / EXPORT & BACKUP"
        title="数据管理"
        subtitle="漏洞数据导出、SQLite 一致性备份与恢复"
        actions={<Button onClick={reload} disabled={loading}>↻ 刷新</Button>}
      />
      {error && <p className="form-error" role="alert">加载失败：{error}</p>}

      <div className="panel-grid">
        <Panel title="导出漏洞" code="EXPORT">
          <p className="runtime-action-desc">
            按当前选择的等级导出完整字段（含描述、参考链接与处置状态），CSV 带 BOM，可直接用 Excel 打开。
          </p>
          <div className="data-export-row">
            <SelectBox value={severity} onChange={setSeverity} options={SEVERITIES} placeholder="全部等级" />
            <Button onClick={() => run('export', () => download(`/vulns/export${qs({ severity })}`), '导出已开始')} disabled={busy === 'export'}>
              {busy === 'export' ? '导出中…' : '↓ 导出 CSV'}
            </Button>
            <Button onClick={() => run('export-xlsx', () => download(`/vulns/export-xlsx${qs({ severity })}`), '导出已开始')} disabled={busy === 'export-xlsx'}>
              {busy === 'export-xlsx' ? '导出中…' : '↓ 导出 XLSX'}
            </Button>
          </div>
          <p className="panel-hint mono">需要更精细的组合筛选，请前往「漏洞管理」页面使用搜索栏后导出。</p>
        </Panel>

        <Panel title="当前数据库" code="DATABASE">
          <dl className="detail-list mono">
            <div><dt>文件</dt><dd className="data-path">{current.path || '—'}</dd></div>
            <div><dt>大小</dt><dd>{formatBytes(current.size)}</dd></div>
            <div><dt>备份数</dt><dd>{current.backups ?? '—'}</dd></div>
            <div><dt>采集器</dt><dd>{status?.online ? '运行中（恢复前需停止）' : '已停止（可恢复）'}</dd></div>
          </dl>
        </Panel>

        <Panel title="Schema 版本" code="MIGRATIONS">
          <dl className="detail-list mono">
            <div><dt>当前版本</dt><dd>v{schema?.current_version ?? '—'}</dd></div>
            <div><dt>最新版本</dt><dd>v{schema?.latest_version ?? '—'}</dd></div>
            <div><dt>待执行迁移</dt><dd>{schema?.pending ?? '—'}</dd></div>
            <div><dt>Web 表数量</dt><dd>{schema?.web_tables ?? '—'}</dd></div>
          </dl>
          {!!schema?.migrations?.length && (
            <div className="schema-history mono">
              {schema.migrations.map((m) => (
                <div key={m.version}>
                  <span>v{m.version} · {m.name}</span>
                  <span>{m.applied_at}</span>
                </div>
              ))}
            </div>
          )}
        </Panel>
      </div>

      <Panel title="备份列表" code="SNAPSHOTS">
        <div className="filter-toolbar data-backup-toolbar">
          <TextInput value={note} onChange={setNote} placeholder="备份备注（可选）" />
          <Button variant="accent" onClick={create} disabled={!isAdmin || busy === 'create'}>
            {busy === 'create' ? '备份中…' : '＋ 创建备份'}
          </Button>
          <Button onClick={runSchedule} disabled={!isAdmin || busy === 'auto'}>
            {busy === 'auto' ? '执行中…' : '立即自动备份'}
          </Button>
          <span className="panel-hint mono">
            {schedule?.enabled
              ? `计划：${schedule.mode === 'interval' ? `每 ${schedule.interval_minutes} 分钟` : `每日 ${schedule.time}`}，保留 ${schedule.keep} 份；下次 ${schedule.next_run_at || '—'}`
              : '自动备份已禁用（设置 WV_BACKUP_ENABLED=0）'}
          </span>
        </div>
        {!isAdmin && <p className="panel-hint mono">仅管理员可创建、恢复或删除备份。</p>}
        <div className="table-wrap">
          <table className="vuln-table console-table data-table">
            <thead>
              <tr>
                <th>备份文件</th>
                <th>备注</th>
                <th>大小</th>
                <th>创建时间</th>
                <th>操作人</th>
                <th>类型</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {items.map((b) => (
                <tr key={b.name}>
                  <td className="mono">{b.name}</td>
                  <td>{b.note || '—'}</td>
                  <td className="mono">{formatBytes(b.size)}</td>
                  <td className="mono">{b.created_at}</td>
                  <td>{b.created_by || '—'}</td>
                  <td><Pill tone={b.auto ? 'muted' : 'accent'}>{b.auto ? '自动' : '手动'}</Pill></td>
                  <td className="data-row-actions">
                    <button onClick={() => run(`dl-${b.name}`, () => download(`/backups/${b.name}`, b.name))} disabled={busy === `dl-${b.name}`}>下载</button>
                    <button onClick={() => setRestoring(b)} disabled={!isAdmin || status?.online}>恢复</button>
                    <button className="danger" onClick={() => run(`del-${b.name}`, () => api.del(`/backups/${b.name}`), '备份已删除')} disabled={!isAdmin || busy === `del-${b.name}`}>删除</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {loading && <LoadingState />}
          {!loading && !items.length && !error && <EmptyState text="暂无备份，点击「创建备份」生成第一个快照" />}
        </div>
      </Panel>

      {restoring && (
        <Modal
          title="恢复数据库"
          subtitle={restoring.name}
          onClose={() => setRestoring(null)}
          footer={
            <>
              <Button onClick={() => setRestoring(null)}>取消</Button>
              <Button variant="accent" onClick={restore} disabled={!!busy}>确认恢复</Button>
            </>
          }
        >
          <p className="restore-warning">
            恢复将用该备份覆盖当前数据库中的所有漏洞、用户、配置与日志数据。
            系统会先自动生成一份「恢复前快照」，可从备份列表找回当前状态。
          </p>
          <Field label="请确认">
            <p className="mono">备份时间：{restoring.created_at} · 大小：{formatBytes(restoring.size)}</p>
          </Field>
        </Modal>
      )}
      <Toast message={toast} onClose={() => setToast('')} />
    </>
  )
}

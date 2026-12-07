import { useEffect, useState } from 'react'
import { api, useQuery } from '../api.js'
import { PageHead, Panel, Pill, Button, StatCard } from '../components/ui.jsx'

const STATE_META = {
  initializing: { label: '初始化中', tone: 'accent' },
  idle: { label: '空闲等待', tone: 'accent' },
  collecting: { label: '采集中', tone: 'accent' },
  sleeping: { label: '夜间休眠', tone: 'muted' },
  offline: { label: '离线', tone: 'danger' },
}

function ago(seconds) {
  if (seconds == null) return '—'
  if (seconds < 5) return '刚刚'
  if (seconds < 60) return `${seconds} 秒前`
  if (seconds < 3600) return `${Math.floor(seconds / 60)} 分钟前`
  return `${Math.floor(seconds / 3600)} 小时前`
}

export default function Runtime({ user }) {
  const canCollect = user.role === 'admin' || user.role === 'operator'
  const { data, error, loading, reload } = useQuery(
    () => api.get('/collector/status'), [], { interval: 5000 }
  )
  const { data: runs } = useQuery(
    () => api.get('/collect-runs?pageSize=5'), [], { interval: 10000 }
  )
  const [cmdId, setCmdId] = useState(null)
  const [collecting, setCollecting] = useState(false)
  const [collectMsg, setCollectMsg] = useState('')
  const s = data || {}
  const meta = STATE_META[s.state] || STATE_META.offline

  const triggerCollect = async () => {
    setCollecting(true)
    setCollectMsg('正在下发命令…')
    try {
      const r = await api.post('/collector/collect', {})
      setCmdId(r.id)
      setCollectMsg(`命令 #${r.id} 已下发，等待采集器完成…`)
    } catch (e) {
      setCollectMsg(e.message)
      setCollecting(false)
    }
  }

  useEffect(() => {
    if (!cmdId) return undefined
    let alive = true
    const timer = setInterval(async () => {
      try {
        const c = await api.get(`/commands/${cmdId}`)
        if (!alive) return
        if (c.status === 'done' || c.status === 'failed') {
          clearInterval(timer)
          setCollecting(false)
          setCollectMsg(c.status === 'done' ? `✓ ${c.result}` : `✗ ${c.error || c.result}`)
          reload()
        }
      } catch (e) {
        if (!alive) return
        clearInterval(timer)
        setCollecting(false)
        setCollectMsg(`查询命令状态失败：${e.message}`)
      }
    }, 2000)
    return () => { alive = false; clearInterval(timer) }
  }, [cmdId, reload])

  return (
    <>
      <PageHead
        code="COLLECTOR / RUNTIME STATUS"
        title="采集器运行状态"
        subtitle="Go 采集进程的心跳、巡检节奏与最近一次错误"
        actions={<Button onClick={reload} disabled={loading}>↻ 刷新</Button>}
      />

      {error && <p className="form-error" role="alert">加载失败：{error}</p>}

      <section className="runtime-hero">
        <div className={`runtime-orb ${s.online ? 'is-online' : ''}`}>
          <span className="runtime-orb-core mono">{s.online ? '●' : '○'}</span>
        </div>
        <div className="runtime-hero-text">
          <div className="runtime-hero-line">
            <Pill tone={meta.tone}>{meta.label}</Pill>
            <span className="mono runtime-pid">{s.pid ? `PID ${s.pid}` : 'NO PROCESS'}</span>
          </div>
          <h2>{s.online ? '采集器正在运行' : '未检测到采集器'}</h2>
          <p>{s.online
            ? `心跳 ${ago(s.heartbeat_age)} · 版本 ${s.version || '—'} · 巡检周期 ${s.interval || '—'}`
            : (s.reason || '请确认 watchvuln.exe 已启动，并且是支持 Web 桥接的版本')}</p>
        </div>
      </section>

      <div className="stat-grid">
        <StatCard code="LAST RUN" label="上次巡检" value={s.last_run_at || '尚未执行'} />
        <StatCard code="NEXT RUN" label="下次巡检" value={s.next_run_at || '—'} tone="accent" />
        <StatCard code="SOURCES" label="启用数据源" value={s.source_count ?? '—'} />
        <StatCard code="LOCAL VULNS" label="本地漏洞" value={s.vuln_count ?? '—'} />
      </div>

      <Panel title="手动巡检" code="MANUAL COLLECT" className="runtime-action-panel">
        <div className="runtime-action-row">
          <div>
            <p className="runtime-action-desc">
              立即执行一次全量采集与推送。与定时巡检互斥，执行期间顶栏状态会变为「采集中」。
            </p>
            <p className="panel-hint mono">
              命令通过 SQLite 下发给 watchvuln.exe；采集器离线时无法执行。
            </p>
          </div>
          <Button variant="accent" onClick={triggerCollect} disabled={!canCollect || !s.online || collecting || s.state === 'collecting'}>
            {collecting ? '巡检中…' : '▶ 立即巡检'}
          </Button>
        </div>
        {collectMsg && <p className={`runtime-action-msg ${collectMsg.startsWith('✗') ? 'is-error' : ''}`}>{collectMsg}</p>}
        {!canCollect && <p className="panel-hint mono">只读角色无法触发巡检。</p>}
      </Panel>

      <Panel title="最近巡检" code="RECENT RUNS">
        {(runs?.items || []).length ? (
          <table className="vuln-table console-table runs-table">
            <thead>
              <tr>
                <th>开始时间</th><th>触发</th><th>状态</th>
                <th>候选</th><th>推送</th><th>过滤跳过</th><th>耗时</th>
              </tr>
            </thead>
            <tbody>
              {runs.items.map((r) => (
                <tr key={r.id}>
                  <td className="mono">{r.started_at}</td>
                  <td>{r.trigger === 'manual' ? '手动' : r.trigger === 'diff' ? '差异' : '定时'}</td>
                  <td><Pill tone={r.status === 'done' ? 'ok' : r.status === 'failed' ? 'danger' : 'accent'}>{r.status === 'done' ? '完成' : r.status === 'failed' ? '失败' : '进行中'}</Pill></td>
                  <td className="mono">{r.found}</td>
                  <td className="mono">{r.pushed}</td>
                  <td className="mono">{r.skipped_filtered}</td>
                  <td className="mono">{r.duration_ms ? `${(r.duration_ms / 1000).toFixed(1)}s` : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : <p className="panel-empty mono">暂无巡检记录，启动采集器后将自动记录。</p>}
      </Panel>

      <div className="panel-grid">
        <Panel title="进程信息" code="PROCESS">
          <dl className="detail-list mono">
            <div><dt>进程 PID</dt><dd>{s.pid || '—'}</dd></div>
            <div><dt>版本</dt><dd>{s.version || '—'}</dd></div>
            <div><dt>启动时间</dt><dd>{s.started_at || '—'}</dd></div>
            <div><dt>最近心跳</dt><dd>{s.heartbeat_at || '—'}</dd></div>
            <div><dt>巡检周期</dt><dd>{s.interval || '—'}</dd></div>
            <div><dt>运行状态</dt><dd>{meta.label}</dd></div>
          </dl>
        </Panel>
        <Panel title="最近错误" code="LAST ERROR">
          {s.last_error
            ? <pre className="runtime-error mono">{s.last_error}</pre>
            : <p className="panel-empty mono">暂无错误记录</p>}
          <p className="panel-hint mono">详细的运行过程请前往「日志中心」查看。</p>
        </Panel>
      </div>
    </>
  )
}

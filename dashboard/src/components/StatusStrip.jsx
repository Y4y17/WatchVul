import { pad } from '../utils.js'

// 底部：数据源状态 + 推送进度（仪器面板的信息密度）
export default function StatusStrip({ overview }) {
  const sources = overview?.sources || {}
  const pushed = overview?.pushed || 0
  const total = overview?.total || 0
  const pct = total ? ((pushed / total) * 100).toFixed(1) : '0.0'

  const entries = Object.entries(sources).sort((a, b) => b[1] - a[1])
  const max = entries[0]?.[1] || 1

  return (
    <section className="status-strip reveal" aria-labelledby="status-title">
      <div className="status-col">
        <div className="section-head">
          <h2 className="section-title" id="status-title">SOURCE STATUS</h2>
          <span className="section-title-sub">数据源 · {entries.length} 个</span>
        </div>
        <div className="source-list">
          {entries.map(([name, count]) => (
            <div className="source-item" key={name}>
              <span className="source-name">{name}</span>
              <span className="source-track" aria-hidden="true">
                <span className="source-fill" style={{ width: `${(count / max) * 100}%` }} />
              </span>
              <span className="source-count mono">{pad(count, 3)}</span>
            </div>
          ))}
        </div>
      </div>

      <div className="status-col status-col-push">
        <div className="section-head">
          <h2 className="section-title">PUSH COVERAGE</h2>
          <span className="section-title-sub">推送覆盖</span>
        </div>
        <div className="push-gauge">
          <span className="push-gauge-num mono">{pct}<small>%</small></span>
          <div className="push-gauge-track" aria-hidden="true">
            <span className="push-gauge-fill" style={{ width: `${pct}%` }} />
          </div>
          <div className="push-gauge-meta mono">
            <span>{pad(pushed, 3)} PUSHED</span>
            <span>{pad(total - pushed, 3)} PENDING</span>
          </div>
        </div>
        <p className="push-note">仅新增／升级／新增标签的漏洞会被推送，未推送属正常归档状态。</p>
      </div>
    </section>
  )
}

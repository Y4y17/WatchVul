const ORDER = [
  { key: '严重', cls: 'sev-critical', code: 'CRITICAL' },
  { key: '高危', cls: 'sev-high', code: 'HIGH' },
  { key: '中危', cls: 'sev-medium', code: 'MEDIUM' },
  { key: '低危', cls: 'sev-low', code: 'LOW' },
]

// 危害分布：一条分段刻度条 + 图例（仪器面板质感）
export default function SeverityBar({ severity = {} }) {
  const total = ORDER.reduce((sum, s) => sum + (severity[s.key] || 0), 0) || 1

  return (
    <section className="severity-section reveal" aria-labelledby="sev-title">
      <div className="section-head">
        <h2 className="section-title" id="sev-title">SEVERITY DISTRIBUTION</h2>
        <span className="section-title-sub">危害分布</span>
      </div>

      <div
        className="sev-track"
        role="img"
        aria-label={ORDER.map(s => `${s.key} ${severity[s.key] || 0} 条`).join('，')}
      >
        {ORDER.map((s) => {
          const n = severity[s.key] || 0
          const pct = (n / total) * 100
          return pct > 0
            ? <span key={s.key} className={`sev-seg ${s.cls}`} style={{ width: `${pct}%` }} />
            : null
        })}
      </div>

      <div className="sev-legend">
        {ORDER.map((s) => {
          const n = severity[s.key] || 0
          const pct = ((n / total) * 100).toFixed(1)
          return (
            <div className="legend-item" key={s.key}>
              <span className={`legend-dot ${s.cls}`} aria-hidden="true" />
              <span className="legend-code mono">{s.code}</span>
              <span className="legend-count mono">{n}</span>
              <span className="legend-pct mono">{pct}%</span>
            </div>
          )
        })}
      </div>
    </section>
  )
}

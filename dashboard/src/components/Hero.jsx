import { useEffect, useRef, useState } from 'react'
import { pad } from '../utils.js'

// 数字滚动动画：从 0 递增到目标值（尊重 reduced-motion）
function useCountUp(target, duration = 900) {
  const [value, setValue] = useState(0)
  const reduce = useRef(
    typeof window !== 'undefined' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches
  )

  useEffect(() => {
    if (target == null) return
    if (reduce.current) { setValue(target); return }
    let raf
    const start = performance.now()
    const from = 0
    const tick = (now) => {
      const p = Math.min(1, (now - start) / duration)
      const eased = 1 - Math.pow(1 - p, 4) // easeOutQuart
      setValue(Math.round(from + (target - from) * eased))
      if (p < 1) raf = requestAnimationFrame(tick)
    }
    raf = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(raf)
  }, [target, duration])

  return value
}

// 巨型读数 + 等级统计块（非对称构成）
export default function Hero({ overview }) {
  const total = useCountUp(overview?.total)
  const critical = overview?.severity?.严重 ?? 0
  const high = overview?.severity?.高危 ?? 0
  const pushed = overview?.pushed ?? 0
  const recent = overview?.recent_24h ?? 0

  const stats = [
    { code: 'CRITICAL', label: '严重', value: critical, cls: 'sev-critical' },
    { code: 'HIGH', label: '高危', value: high, cls: 'sev-high' },
    { code: 'PUSHED', label: '已推送', value: pushed, cls: 'is-pushed' },
    { code: '24H', label: '近24h', value: recent, cls: 'is-recent' },
  ]

  return (
    <section className="hero reveal" aria-labelledby="hero-title">
      <div className="hero-primary">
        <p className="eyebrow" id="hero-title">
          <span className="eyebrow-line" aria-hidden="true" />
          TOTAL VULNERABILITIES / 累计收录
        </p>
        <div className="hero-number" data-testid="hero-number">{pad(total, 3)}</div>
        <p className="hero-caption">条漏洞记录已归档到本地数据库</p>
      </div>

      <div className="hero-stats" role="group" aria-label="漏洞等级统计">
        {stats.map((s) => (
          <div className="stat-block" key={s.code}>
            <span className={`stat-bar ${s.cls}`} aria-hidden="true" />
            <div className="stat-body">
              <span className="stat-code mono">{s.code}</span>
              <span className="stat-number mono">{pad(s.value, 3)}</span>
              <span className="stat-label">{s.label}</span>
            </div>
          </div>
        ))}
      </div>
    </section>
  )
}

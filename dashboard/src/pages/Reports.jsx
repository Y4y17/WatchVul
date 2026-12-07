import { useState } from 'react'
import { api, qs, useQuery } from '../api.js'
import { PageHead, SelectBox, Panel, StatCard, LoadingState, EmptyState } from '../components/ui.jsx'

const DAYS = [
  { value: '7', label: '近 7 天' },
  { value: '30', label: '近 30 天' },
  { value: '90', label: '近 90 天' },
]

function Delta({ value }) {
  const tone = value > 0 ? 'up' : value < 0 ? 'down' : ''
  return <span className={`report-delta mono ${tone}`}>{value > 0 ? '+' : ''}{value}%</span>
}

export default function Reports() {
  const [days, setDays] = useState('30')
  const { data, error, loading } = useQuery(() => api.get(`/reports${qs({ days })}`), [days])

  const comparison = data?.comparison
  const sources = data?.sources || []
  const steps = data?.funnel?.steps || []
  const maxStep = Math.max(1, ...steps.map((s) => s.value))
  const sla = data?.sla || {}

  return (
    <>
      <PageHead
        code="REPORTS / ANALYTICS"
        title="数据报表"
        subtitle="时间对比、数据源有效性、推送漏斗与处置 SLA"
        actions={<SelectBox value={days} onChange={setDays} options={DAYS} placeholder="时间范围" />}
      />
      {error && <p className="form-error" role="alert">加载失败：{error}</p>}
      {loading && !data && <LoadingState />}
      {data && (
        <>
          <div className="stat-grid">
            <StatCard code="REPORT / DISCOVERED" label="本期发现" value={comparison.current.total} tone="accent" />
            <StatCard code="REPORT / PUSHED" label="本期推送" value={comparison.current.pushed} tone="ok" />
            <StatCard code="REPORT / CRITICAL" label="严重+高危" value={comparison.current.critical_high} tone="default" />
            <StatCard code="REPORT / SLA" label="按时处置率" value={`${sla.on_time_rate}%`} tone="warn" />
          </div>

          <div className="panel-grid">
            <Panel title="时间范围对比" code="PERIOD COMPARISON">
              <table className="vuln-table console-table report-table">
                <thead><tr><th>指标</th><th>本期</th><th>上期</th><th>变化</th></tr></thead>
                <tbody>
                  <tr><td>发现漏洞</td><td className="mono">{comparison.current.total}</td><td className="mono">{comparison.previous.total}</td><td><Delta value={comparison.delta.total} /></td></tr>
                  <tr><td>已推送</td><td className="mono">{comparison.current.pushed}</td><td className="mono">{comparison.previous.pushed}</td><td><Delta value={comparison.delta.pushed} /></td></tr>
                  <tr><td>严重+高危</td><td className="mono">{comparison.current.critical_high}</td><td className="mono">{comparison.previous.critical_high}</td><td><Delta value={comparison.delta.critical_high} /></td></tr>
                </tbody>
              </table>
              <p className="panel-hint mono">
                {data.range.current[0]} → {data.range.current[1]} · 对比 {data.range.previous[0]} → {data.range.previous[1]}
              </p>
            </Panel>

            <Panel title="处置 SLA" code="WORKFLOW SLA">
              <dl className="detail-list mono">
                <div><dt>已修复（本期）</dt><dd>{sla.resolved}</dd></div>
                <div><dt>平均修复时长</dt><dd>{sla.avg_hours} 小时</dd></div>
                <div><dt>按时处置率</dt><dd>{sla.on_time_rate}%</dd></div>
                <div><dt>当前逾期未处置</dt><dd>{sla.overdue}</dd></div>
              </dl>
              <p className="panel-hint mono">按时率以工单截止日期与修复时间比较；无截止日期视为按时。</p>
            </Panel>
          </div>

          <Panel title="数据源有效性" code="SOURCE EFFECTIVENESS">
            <table className="vuln-table console-table report-table">
              <thead><tr><th>数据源</th><th>发现</th><th>严重+高危</th><th>已推送</th><th>推送率</th></tr></thead>
              <tbody>
                {sources.map((s) => (
                  <tr key={s.source}>
                    <td>{s.source}</td>
                    <td className="mono">{s.total}</td>
                    <td className="mono">{s.critical_high}</td>
                    <td className="mono">{s.pushed}</td>
                    <td>
                      <div className="report-rate">
                        <span className="report-rate-bar"><i style={{ width: `${s.push_rate}%` }} /></span>
                        <span className="mono">{s.push_rate}%</span>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!sources.length && <EmptyState text="所选时间范围内没有漏洞数据" />}
          </Panel>

          <Panel title="推送漏斗" code="PUSH FUNNEL">
            <p className="panel-hint mono">基于 {data.funnel.runs} 次巡检的统计汇总，渠道实际送达：成功 {data.funnel.channels.success} · 失败 {data.funnel.channels.failed}。</p>
            <div className="report-funnel">
              {steps.map((s) => (
                <div className="report-funnel-row" key={s.key}>
                  <span className="report-funnel-label">{s.label}</span>
                  <span className="report-funnel-track"><i style={{ width: `${(s.value / maxStep) * 100}%` }} /></span>
                  <span className="report-funnel-value mono">{s.value}</span>
                </div>
              ))}
            </div>
          </Panel>
        </>
      )}
    </>
  )
}

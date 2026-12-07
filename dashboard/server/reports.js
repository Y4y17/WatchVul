/**
 * WatchVuln 深层报表
 * ---------------------------------------------------------------
 * 基于现有 SQLite 表计算：时间范围对比、数据源有效性、推送漏斗、处置 SLA。
 */
import { db, sourceOf } from './db.js'

function dayStr(offsetDays) {
  const d = new Date()
  d.setHours(12, 0, 0, 0)
  d.setDate(d.getDate() + offsetDays)
  const p = (n) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`
}

function rangeStats(start, end) {
  const total = db.prepare(`SELECT count(*) n, COALESCE(sum(pushed),0) pushed
                            FROM vuln_informations
                            WHERE substr(create_time,1,10) >= ? AND substr(create_time,1,10) < ?`)
    .get(start, end)
  const sevRows = db.prepare(`SELECT severity, count(*) n FROM vuln_informations
                              WHERE substr(create_time,1,10) >= ? AND substr(create_time,1,10) < ?
                              GROUP BY severity`).all(start, end)
  const severity = { 严重: 0, 高危: 0, 中危: 0, 低危: 0, 其它: 0 }
  for (const r of sevRows) severity[r.severity in severity ? r.severity : '其它'] += r.n
  return {
    total: total.n,
    pushed: total.pushed,
    critical_high: severity.严重 + severity.高危,
    severity,
  }
}

function pct(cur, prev) {
  if (!prev) return cur ? 100 : 0
  return Math.round(((cur - prev) / prev) * 1000) / 10
}

export function getReports(params = {}) {
  const days = Math.min(365, Math.max(1, Number(params.days) || 30))
  const curStart = dayStr(-(days - 1))
  const curEnd = dayStr(1)
  const prevStart = dayStr(-(days * 2 - 1))
  const prevEnd = curStart

  const current = rangeStats(curStart, curEnd)
  const previous = rangeStats(prevStart, prevEnd)

  // 数据源有效性
  const sourceRows = db.prepare(`SELECT key, "from" AS from_url, severity, pushed
                                 FROM vuln_informations
                                 WHERE substr(create_time,1,10) >= ? AND substr(create_time,1,10) < ?`)
    .all(curStart, curEnd)
  const sourceMap = new Map()
  for (const row of sourceRows) {
    const name = sourceOf(row.key, row.from_url)
    const item = sourceMap.get(name) || { source: name, total: 0, critical_high: 0, pushed: 0 }
    item.total += 1
    if (row.severity === '严重' || row.severity === '高危') item.critical_high += 1
    item.pushed += row.pushed ? 1 : 0
    sourceMap.set(name, item)
  }
  const sources = [...sourceMap.values()]
    .map((s) => ({ ...s, push_rate: s.total ? Math.round((s.pushed / s.total) * 1000) / 10 : 0 }))
    .sort((a, b) => b.total - a.total)

  // 推送漏斗（巡检统计 + 逐渠道推送日志）
  const funnelRow = db.prepare(`SELECT COALESCE(sum(found),0) found,
                                       COALESCE(sum(skipped_filtered),0) filtered,
                                       COALESCE(sum(skipped_duplicate),0) duplicate,
                                       COALESCE(sum(skipped_pushed),0) already_pushed,
                                       COALESCE(sum(pushed),0) pushed,
                                       COALESCE(sum(push_failed),0) push_failed,
                                       count(*) runs
                                FROM web_collect_runs
                                WHERE substr(started_at,1,10) >= ? AND substr(started_at,1,10) < ?`)
    .get(curStart, curEnd)
  const channelRows = db.prepare(`SELECT status, count(*) n FROM web_push_logs
                                  WHERE substr(created_at,1,10) >= ? AND substr(created_at,1,10) < ?
                                  GROUP BY status`).all(curStart, curEnd)
  const channels = { success: 0, failed: 0, other: 0 }
  for (const r of channelRows) {
    const key = r.status === 'success' ? 'success' : r.status === 'failed' ? 'failed' : 'other'
    channels[key] += r.n
  }
  const funnel = [
    { key: 'found', label: '巡检发现', value: funnelRow.found },
    { key: 'filtered', label: '过滤跳过', value: funnelRow.filtered },
    { key: 'duplicate', label: '重复跳过', value: funnelRow.duplicate },
    { key: 'already_pushed', label: '已推送跳过', value: funnelRow.already_pushed },
    { key: 'pushed', label: '执行推送', value: funnelRow.pushed },
    { key: 'push_failed', label: '推送失败', value: funnelRow.push_failed },
  ]

  // 处置 SLA
  const resolved = db.prepare(`SELECT count(*) total,
                                      COALESCE(avg((julianday(m.updated_at) - julianday(substr(v.create_time,1,19))) * 24),0) avg_hours
                               FROM web_vuln_meta m
                               JOIN vuln_informations v ON v.id = m.vuln_id
                               WHERE m.status = 'resolved' AND m.updated_at >= ?`).get(curStart)
  const onTime = db.prepare(`SELECT count(*) total,
                                    COALESCE(sum(CASE WHEN m.due_at = '' OR date(m.updated_at) <= date(m.due_at) THEN 1 ELSE 0 END),0) n
                             FROM web_vuln_meta m
                             WHERE m.status = 'resolved' AND m.updated_at >= ?`).get(curStart)
  const overdue = db.prepare(`SELECT count(*) n
                              FROM web_vuln_meta m
                              WHERE COALESCE(m.status,'pending') NOT IN ('resolved','ignored')
                                AND m.due_at != '' AND date(m.due_at) < date('now','localtime')`).get().n
  const sla = {
    resolved: resolved.total,
    avg_hours: Math.round(resolved.avg_hours * 10) / 10,
    on_time_rate: onTime.total ? Math.round((onTime.n / onTime.total) * 1000) / 10 : 0,
    overdue,
  }

  return {
    days,
    range: { current: [curStart, curEnd], previous: [prevStart, prevEnd] },
    comparison: {
      current,
      previous,
      delta: {
        total: pct(current.total, previous.total),
        pushed: pct(current.pushed, previous.pushed),
        critical_high: pct(current.critical_high, previous.critical_high),
      },
    },
    sources,
    funnel: { steps: funnel, runs: funnelRow.runs, channels },
    sla,
  }
}

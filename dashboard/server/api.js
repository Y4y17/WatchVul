/**
 * WatchVuln 本地漏洞运营控制台 · API 服务
 * ---------------------------------------------------------------
 * 零第三方依赖。启动：node server/api.js（默认 8787）
 * 单一入口提供认证、漏洞、数据源、推送、用户、系统设置、审计日志。
 */
import { createServer } from 'node:http'
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  db, ROOT, CONFIG_PATH, DB_PATH, now, hashPassword, verifyPassword, cleanTime,
  sourceOf, rowToVuln, audit, getSchemaInfo, parseJSON, SOURCE_LABELS,
  getAuditRetention, pruneAuditLogs,
} from './db.js'
import {
  currentUser, login, setSession, clearSession,
  hasPerm, ROLE_LABELS, pruneSessions, getSessionHash,
  getLoginPolicy, getSessionPolicy, checkLoginGuard, noteLoginFailure, clearLoginFailures,
  listLoginAttempts, unlockLoginAttempt,
  listSessions, revokeSession, revokeOtherSessions,
} from './auth.js'
import {
  getConfig, updateConfig, getPushers, setPushers,
  getRawConfig, saveRawConfig, restoreBackup, PUSHER_TYPES,
  getAIFilter, setAIFilter,
} from './config.js'
import {
  listBackups, createBackup, backupPath, deleteBackup,
  restoreBackup as restoreDatabase,
  getBackupSchedule, runBackupNow, startBackupScheduler, stopBackupScheduler,
} from './backup.js'
import { createXlsx, createZip } from './xlsx.js'
import { getReports } from './reports.js'

/* ---------- AI 情报 ---------- */

const sanitizeFileName = (s) => String(s ?? '').trim().replace(/[\/\\:*?"<>|\x00-\x1f\x7f]/g, '_').trim()

// 按字节截断但不切断 UTF-8 字符
function truncateBytes(s, max) {
  const buf = Buffer.from(s, 'utf8')
  if (buf.length <= max) return s
  let cut = buf.subarray(0, max).toString('utf8')
  // Buffer.toString 对截断的多字节序列会替换为 U+FFFD，逐个去掉
  while (cut.endsWith('\uFFFD')) cut = cut.slice(0, -1)
  return cut.replace(/[ \-_]+$/, '')
}

/** AI 报告所属产品名（用于 ZIP 内文件夹名），与文件名中的产品段保持一致。 */
function aiDocProduct(row) {
  const doc = parseJSON(row.doc_json, null) || {}
  const id = sanitizeFileName(row.cve || row.vuln_key || `ai-doc-${row.id}`)
  let product = sanitizeFileName(doc.product || row.product || row.cve)
  if (!product || product === 'ai') product = id || 'unknown'
  return truncateBytes(product, 40) || 'unknown'
}

/**
 * AI 情报文档下载文件名：产品名-漏洞名-漏洞编号.md
 * 与 Go 端 buildDocFileName 规则一致：中段各截断 40 字节（UTF-8 安全），编号完整保留。
 */
function aiDocFileName(row, product) {
  const doc = parseJSON(row.doc_json, null) || {}
  const id = sanitizeFileName(row.cve || row.vuln_key || `ai-doc-${row.id}`)
  let name = sanitizeFileName(doc.name || row.title || 'vuln')
  if (!name) name = 'vuln'
  name = truncateBytes(name, 40) || 'vuln'
  return `${product || aiDocProduct(row)}-${name}-${id || 'unknown'}`
}

/**
 * 批量导出 ZIP 内的文件清单。
 * 结构：漏洞报告/产品名/产品名-漏洞名-编号.md；同名文件自动加序号避免覆盖。
 */
export function buildAIDocExportFiles(rows, { root = '漏洞报告' } = {}) {
  const used = new Set()
  return rows.map((row) => {
    const product = aiDocProduct(row)
    const base = aiDocFileName(row, product)
    // root 为空时（单条下载）压缩包内直接是 产品名/文件名；批量导出则多一层「漏洞报告」根目录
    const prefix = root ? `${root}/` : ''
    let name = `${prefix}${product}/${base}.md`
    let n = 2
    while (used.has(name)) name = `${prefix}${product}/${base}-${n++}.md`
    used.add(name)
    return { name, data: Buffer.from(row.doc_markdown || '', 'utf8') }
  })
}

function aiDocRow(r) {
  if (!r) return null
  return {
    id: r.id,
    vuln_key: r.vuln_key,
    title: r.title || '',
    severity: r.severity || '',
    cve: r.cve || '',
    related: !!r.related,
    confidence: Number(r.confidence) || 0,
    product: r.product || '',
    category: r.category || '',
    reason: r.reason || '',
    judgment_source: r.judgment_source || '',
    doc: parseJSON(r.doc_json, null),
    doc_markdown: r.doc_markdown || '',
    doc_path: r.doc_path || '',
    model: r.model || '',
    status: r.status || 'done',
    review_status: r.review_status || 'pending',
    reviewer: r.reviewer || '',
    review_note: r.review_note || '',
    reviewed_at: r.reviewed_at || '',
    sync_status: r.sync_status || 'not_synced',
    doc_version: Number(r.doc_version) || 1,
    error: r.error || '',
    created_at: r.created_at,
    updated_at: r.updated_at,
  }
}

const AI_DOC_FIELDS = [
  ['name', '漏洞名称'],
  ['product', '产品信息'],
  ['affected_version', '漏洞影响版本'],
  ['detail', '漏洞详细信息'],
  ['root_cause', '漏洞成因'],
  ['attack_path', '攻击路径'],
  ['impact', '影响面'],
  ['detection', '检测与缓解建议'],
  ['poc', '漏洞复现 POC'],
  ['fix', '漏洞修复意见'],
]

// POC 来源标记（布尔），独立于文本字段，编辑时保留。
const AI_DOC_BOOL_FIELDS = ['poc_generated']
// 参考链接数组字段
const AI_DOC_LIST_FIELDS = ['refs_used']

const AI_REVIEW_STATUS = { approve: 'approved', reject: 'rejected' }

/** 字段编辑后重算 Markdown：正文按模板重生成，保留原文里的「情报元数据」段落。 */
function renderAIDocMarkdown(doc, row) {
  const name = String(doc.name || row.title || '').trim()
  const out = [`# ${name}`, '']
  const deepLabels = new Set(['漏洞成因', '攻击路径', '影响面', '检测与缓解建议'])
  let deepStarted = false
  for (const [key, label] of AI_DOC_FIELDS) {
    // 深度分析章节用三级标题归入「技术深度分析」
    if (deepLabels.has(label)) {
      if (!deepStarted) { out.push('## 技术深度分析', ''); deepStarted = true }
      if (!String(doc[key] ?? '').trim()) continue
      out.push(`### ${label}`, '', String(doc[key] ?? ''), '')
      continue
    }
    if (deepStarted) { out.push(''); deepStarted = false }
    if (key === 'poc' && doc.poc_generated) {
      // 剥掉模型可能在正文里自带的提示行，统一加粗高亮，避免重复
      const lines = String(doc[key] ?? '').split('\n')
        .filter((ln) => !(ln.includes('AI 生成') && ln.trim().startsWith('>')))
      out.push('## 漏洞复现 POC', '',
        '> ⚠️ **安全提示：以下 POC 由 AI 基于漏洞信息生成，未经实测验证，仅供授权环境下的安全研究与复现验证。**', '',
        lines.join('\n').trim(), '')
      continue
    }
    out.push(`## ${label}`, '', String(doc[key] ?? ''), '')
  }
  if (deepStarted) out.push('')
  // 参考来源
  if (Array.isArray(doc.refs_used) && doc.refs_used.length) {
    out.push('## 参考来源', '')
    for (const r of doc.refs_used) out.push(`- ${r}`)
    out.push('')
  }
  const src = String(row.doc_markdown || '')
  const metaAt = src.indexOf('## 情报元数据')
  if (metaAt >= 0) {
    let meta = src.slice(metaAt).trimEnd()
    // 同步 POC 来源标记行，避免编辑后与 doc_json 不一致
    const pocLine = doc.poc_generated
      ? '- POC 来源：⚠️ AI 生成（未经实测验证）'
      : '- POC 来源：公开信息 / 未提供'
    if (/- POC 来源：/.test(meta)) {
      meta = meta.replace(/- POC 来源：.*/, pocLine)
    } else {
      meta = meta.replace(/(- AI 判定：[^\n]*)/, `$1\n${pocLine}`)
    }
    out.push(meta, '')
  } else {
    const pocLine = doc.poc_generated
      ? '- POC 来源：⚠️ AI 生成（未经实测验证）'
      : '- POC 来源：公开信息 / 未提供'
    out.push('## 情报元数据', '', `- 严重度：${row.severity || '—'}`)
    if (row.cve) out.push(`- CVE：${row.cve}`)
    out.push(`- AI 判定：${row.category || '—'} / ${row.judgment_source || '—'}（置信度 ${(Number(row.confidence) || 0).toFixed(2)}，依据：${row.reason || '—'}）`, pocLine, '')
  }
  return out.join('\n')
}

/** 把编辑后的 Markdown 写回原 .md 文件，限定在配置的文档目录内。 */
function syncAIDocFile(row, markdown) {
  if (!row.doc_path) return { ok: false, reason: '该文档未配置本地文件' }
  let docDir
  try { docDir = path.resolve(ROOT, String(getAIFilter({ reveal: true }).doc_dir || 'ai_docs')) }
  catch { docDir = path.resolve(ROOT, 'ai_docs') }
  const target = path.resolve(ROOT, String(row.doc_path))
  if (target !== docDir && !target.startsWith(docDir + path.sep)) {
    return { ok: false, reason: '本地文件路径不在文档目录内，已跳过同步' }
  }
  try {
    fs.mkdirSync(path.dirname(target), { recursive: true })
    fs.writeFileSync(target, markdown, 'utf8')
    return { ok: true, path: target }
  } catch (err) {
    return { ok: false, reason: err.message || String(err) }
  }
}

/** AI 报告列表与批量下载共用同一套筛选条件，保证「所见即所得」。 */
function aiDocFilter(params) {
  const where = []
  const args = []
  if (params.q) {
    const like = `%${params.q}%`
    where.push('(title LIKE ? OR cve LIKE ? OR product LIKE ? OR reason LIKE ? OR vuln_key LIKE ?)')
    args.push(like, like, like, like, like)
  }
  if (params.related === '1' || params.related === '0') {
    where.push('related = ?')
    args.push(Number(params.related))
  }
  if (params.category) { where.push('category = ?'); args.push(params.category) }
  if (params.judgment_source) { where.push('judgment_source = ?'); args.push(params.judgment_source) }
  if (params.status) { where.push('status = ?'); args.push(params.status) }
  if (params.review_status) { where.push('review_status = ?'); args.push(params.review_status) }
  // 报告生成时间范围（YYYY-MM-DD，含边界），created_at 为本地时间字符串
  if (params.from && /^\d{4}-\d{2}-\d{2}$/.test(params.from)) {
    where.push('substr(created_at, 1, 10) >= ?')
    args.push(params.from)
  }
  if (params.to && /^\d{4}-\d{2}-\d{2}$/.test(params.to)) {
    where.push('substr(created_at, 1, 10) <= ?')
    args.push(params.to)
  }
  return { wsql: where.length ? `WHERE ${where.join(' AND ')}` : '', args }
}

function getAIDocs(params) {
  const { wsql, args } = aiDocFilter(params)
  const total = db.prepare(`SELECT count(*) n FROM web_ai_docs ${wsql}`).get(...args).n
  const pageSize = Math.max(1, Math.min(200, Number(params.pageSize) || 20))
  const page = Math.max(1, Number(params.page) || 1)
  const rows = db.prepare(`SELECT * FROM web_ai_docs ${wsql} ORDER BY id DESC LIMIT ? OFFSET ?`)
    .all(...args, pageSize, (page - 1) * pageSize)
  return { items: rows.map(aiDocRow), total, page, pageSize }
}

function getAIStats() {
  const rows = db.prepare('SELECT related, category, judgment_source, status, confidence, review_status, sync_status FROM web_ai_docs').all()
  const countBy = (key) => rows.reduce((acc, r) => {
    const k = r[key] || 'unknown'
    acc[k] = (acc[k] || 0) + 1
    return acc
  }, {})
  const relatedRows = rows.filter((r) => r.related)
  return {
    total: rows.length,
    related: relatedRows.length,
    failed: rows.filter((r) => r.status === 'failed').length,
    avg_confidence: relatedRows.length
      ? relatedRows.reduce((s, r) => s + (Number(r.confidence) || 0), 0) / relatedRows.length
      : 0,
    categories: countBy('category'),
    sources: countBy('judgment_source'),
    pending_review: rows.filter((r) => r.review_status === 'pending').length,
    approved: rows.filter((r) => r.review_status === 'approved').length,
    rejected: rows.filter((r) => r.review_status === 'rejected').length,
    awaiting_sync: rows.filter((r) => r.sync_status === 'pending' && r.review_status === 'approved').length,
  }
}

function aiEndpoint(baseURL) {
  const base = String(baseURL || '').trim().replace(/\/+$/, '')
  if (!base) return ''
  if (base.endsWith('/chat/completions')) return base
  return base.endsWith('/v1') ? `${base}/chat/completions` : `${base}/v1/chat/completions`
}

const PORT = Number(process.env.API_PORT || 8787)
const COOKIE_NAME = 'wv_session'

/* ---------- HTTP 工具 ---------- */

function send(res, code, data) {
  const body = JSON.stringify(data)
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Credentials': 'true',
    'Cache-Control': 'no-store',
  })
  res.end(body)
}

function ok(res, data) { send(res, 200, { ok: true, data }) }
function fail(res, code, error, extra = {}) { send(res, code, { ok: false, error, ...extra }) }

function readBody(req) {
  return new Promise((resolve, reject) => {
    let buf = ''
    req.on('data', (chunk) => {
      buf += chunk
      if (buf.length > 1024 * 1024) reject(new Error('请求体过大'))
    })
    req.on('end', () => {
      if (!buf) return resolve({})
      try { resolve(JSON.parse(buf)) } catch { reject(new Error('JSON 格式错误')) }
    })
    req.on('error', reject)
  })
}

function clientIp(req) {
  return (req.headers['x-forwarded-for'] || '').split(',')[0].trim()
    || req.socket.remoteAddress || ''
}

function pageOf(params, defaultSize = 20) {
  return {
    page: Math.max(1, Number(params.page) || 1),
    pageSize: Math.min(200, Math.max(1, Number(params.pageSize) || defaultSize)),
  }
}

function publicUser(u) {
  return {
    id: u.id,
    username: u.username,
    role: u.role,
    role_label: ROLE_LABELS[u.role] || u.role,
    display_name: u.display_name,
    status: u.status,
    created_at: u.created_at || null,
    updated_at: u.updated_at || null,
    last_login_at: cleanTime(u.last_login_at) || u.last_login_at || null,
  }
}

/** 权限校验：无权限时直接回 403 并返回 false */
function permit(user, perm, res) {
  if (hasPerm(user, perm)) return true
  fail(res, 403, '无权限执行此操作', { code: 'FORBIDDEN' })
  return false
}

/* ---------- 概览 ---------- */

function getOverview() {
  const total = db.prepare('SELECT count(*) n FROM vuln_informations').get().n
  const pushed = db.prepare('SELECT count(*) n FROM vuln_informations WHERE pushed = 1').get().n
  const sevRows = db.prepare('SELECT severity, count(*) n FROM vuln_informations GROUP BY severity').all()
  const severity = { 严重: 0, 高危: 0, 中危: 0, 低危: 0, 其它: 0 }
  for (const r of sevRows) severity[r.severity in severity ? r.severity : '其它'] += r.n

  const srcRows = db.prepare('SELECT key, "from" AS from_url FROM vuln_informations').all()
  const sources = {}
  for (const r of srcRows) {
    const s = sourceOf(r.key, r.from_url)
    sources[s] = (sources[s] || 0) + 1
  }

  const range = db.prepare('SELECT min(create_time) mn, max(create_time) mx FROM vuln_informations').get()
  const recent = db.prepare(`
    SELECT count(*) n FROM vuln_informations
    WHERE substr(create_time, 1, 19) >= datetime('now', 'localtime', '-1 day')
  `).get().n
  const week = db.prepare(`
    SELECT count(*) n FROM vuln_informations
    WHERE substr(create_time, 1, 19) >= datetime('now', 'localtime', '-7 day')
  `).get().n

  const statusRows = db.prepare('SELECT status, count(*) n FROM web_vuln_meta GROUP BY status').all()
  const workflow = { pending: 0, processing: 0, resolved: 0, ignored: 0 }
  for (const r of statusRows) if (r.status in workflow) workflow[r.status] = r.n
  workflow.pending += total - db.prepare('SELECT count(*) n FROM web_vuln_meta').get().n

  const trend = db.prepare(`
    SELECT substr(create_time, 1, 10) d, count(*) n
    FROM vuln_informations
    WHERE substr(create_time, 1, 19) >= datetime('now', 'localtime', '-7 day')
    GROUP BY d ORDER BY d
  `).all()

  return {
    total, pushed, unpushed: total - pushed,
    severity, sources, workflow,
    recent_24h: recent, recent_7d: week, trend,
    first_seen: cleanTime(range.mn), last_seen: cleanTime(range.mx),
    db_file: DB_PATH.split(/[\\/]/).pop(),
    config_file: CONFIG_PATH.split(/[\\/]/).pop(),
    server_time: new Date().toISOString(),
  }
}

/* ---------- 漏洞管理 ---------- */

const VULN_JOIN = `
  SELECT v.*, m.status meta_status, m.assignee meta_assignee, m.note meta_note,
         m.priority meta_priority, m.due_at meta_due_at,
         m.updated_at meta_updated_at, m.updated_by meta_updated_by
  FROM vuln_informations v
  LEFT JOIN web_vuln_meta m ON m.vuln_id = v.id
`

/** 漏洞列表与导出共用同一套筛选条件，保证「所见即所得」 */
function vulnFilter(params) {
  const where = []
  const args = []
  if (params.q) {
    const like = `%${params.q}%`
    where.push('(v.title LIKE ? OR v.cve LIKE ? OR v.description LIKE ? OR v.key LIKE ?)')
    args.push(like, like, like, like)
  }
  if (params.severity) { where.push('v.severity = ?'); args.push(params.severity) }
  if (params.pushed === '1' || params.pushed === '0') { where.push('v.pushed = ?'); args.push(Number(params.pushed)) }
  if (params.status) { where.push('COALESCE(m.status, \'pending\') = ?'); args.push(params.status) }
  if (params.priority) { where.push("COALESCE(m.priority, 'normal') = ?"); args.push(params.priority) }
  if (params.assignee) { where.push('m.assignee LIKE ?'); args.push(`%${params.assignee}%`) }
  if (params.cveOnly === '1') { where.push("v.cve != ''") }
  // 入库时间范围（YYYY-MM-DD，含边界）；create_time 为 ISO 字符串，取前 10 位即日期
  if (params.from && /^\d{4}-\d{2}-\d{2}$/.test(params.from)) {
    where.push('substr(v.create_time, 1, 10) >= ?')
    args.push(params.from)
  }
  if (params.to && /^\d{4}-\d{2}-\d{2}$/.test(params.to)) {
    where.push('substr(v.create_time, 1, 10) <= ?')
    args.push(params.to)
  }
  return { wsql: where.length ? `WHERE ${where.join(' AND ')}` : '', args }
}

function matchingVulns(params, order = 'v.id DESC') {
  const { wsql, args } = vulnFilter(params)
  let rows = db.prepare(`${VULN_JOIN} ${wsql} ORDER BY ${order}`).all(...args)
  if (params.source) rows = rows.filter((r) => sourceOf(r.key, r.from_url) === params.source)
  return rows
}

function getVulns(params) {
  const orderMap = {
    newest: 'v.id DESC',
    oldest: 'v.id ASC',
    severity: "CASE v.severity WHEN '严重' THEN 4 WHEN '高危' THEN 3 WHEN '中危' THEN 2 WHEN '低危' THEN 1 ELSE 0 END DESC, v.id DESC",
    title: 'v.title ASC',
  }
  const order = orderMap[params.sort] || orderMap.newest

  const rows = matchingVulns(params, order)
  const total = rows.length
  const { page, pageSize } = pageOf(params)
  const start = (page - 1) * pageSize
  const items = rows.slice(start, start + pageSize).map(rowToVuln)
  return { total, page, pageSize, items }
}

function getVuln(id) {
  const r = db.prepare(`${VULN_JOIN} WHERE v.id = ?`).get(Number(id))
  return r ? rowToVuln(r) : null
}

/* ---------- 处置工单 ---------- */

const PRIORITIES = ['low', 'normal', 'high', 'urgent']
const PRIORITY_LABELS = { low: '低', normal: '普通', high: '高', urgent: '紧急' }
const STATUS_LABELS = { pending: '待处理', processing: '处理中', resolved: '已修复', ignored: '已忽略' }

function logWork(vulnId, action, field, fromValue, toValue, comment, user) {
  db.prepare(`INSERT INTO web_vuln_worklog
    (vuln_id, action, field, from_value, to_value, comment, username, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
    .run(Number(vulnId), action, field || '', String(fromValue ?? ''), String(toValue ?? ''),
      String(comment ?? ''), user.username, now())
}

function getWorklog(id) {
  const rows = db.prepare(`SELECT * FROM web_vuln_worklog WHERE vuln_id = ? ORDER BY id DESC`).all(Number(id))
  return rows.map((r) => ({
    ...r,
    created_at: cleanTime(r.created_at) || r.created_at,
  }))
}

function updateVulnMeta(id, patch, user, { silent = false } = {}) {
  const vulnId = Number(id)
  const current = db.prepare('SELECT * FROM web_vuln_meta WHERE vuln_id = ?').get(vulnId)
    || { status: 'pending', assignee: '', note: '', priority: 'normal', due_at: '' }
  const status = STATUS_LABELS[patch.status] ? patch.status : (patch.status ?? current.status)
  const priority = PRIORITIES.includes(patch.priority) ? patch.priority : (patch.priority ?? current.priority)
  const assignee = patch.assignee ?? current.assignee ?? ''
  const note = patch.note ?? current.note ?? ''
  const dueAt = patch.due_at ?? current.due_at ?? ''
  const changed = []

  if (status !== current.status) changed.push(['status', STATUS_LABELS[current.status] || current.status, STATUS_LABELS[status] || status])
  if (assignee !== current.assignee) changed.push(['assignee', current.assignee, assignee])
  if (priority !== current.priority) changed.push(['priority', PRIORITY_LABELS[current.priority] || current.priority, PRIORITY_LABELS[priority] || priority])
  if (dueAt !== current.due_at) changed.push(['due_at', current.due_at, dueAt])
  if (note !== current.note) changed.push(['note', current.note, note])

  db.prepare(`
    INSERT INTO web_vuln_meta (vuln_id, status, assignee, note, priority, due_at, updated_at, updated_by)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(vuln_id) DO UPDATE SET
      status = excluded.status, assignee = excluded.assignee, note = excluded.note,
      priority = excluded.priority, due_at = excluded.due_at,
      updated_at = excluded.updated_at, updated_by = excluded.updated_by
  `).run(vulnId, status, assignee, note, priority, dueAt, now(), user.username)

  for (const [field, from, to] of changed) {
    logWork(vulnId, field, field, from, to, '', user)
  }
  if (!silent) {
    audit(user, 'vuln.meta', `vuln#${vulnId}`, `状态=${status} 负责人=${assignee || '无'} 优先级=${priority} 截止=${dueAt || '无'}`)
  }
  return getVuln(vulnId)
}

function addComment(id, text, user) {
  const vulnId = Number(id)
  if (!db.prepare('SELECT 1 FROM vuln_informations WHERE id = ?').get(vulnId)) return null
  const comment = String(text || '').trim().slice(0, 4000)
  if (!comment) throw new Error('评论内容不能为空')
  logWork(vulnId, 'comment', '', '', '', comment, user)
  audit(user, 'vuln.comment', `vuln#${vulnId}`, '添加处置评论')
  return getWorklog(vulnId)
}

function batchUpdateVulns(ids, patch, user) {
  const list = [...new Set((Array.isArray(ids) ? ids : []).map(Number).filter((n) => Number.isFinite(n) && n > 0))]
  if (!list.length) throw new Error('请先选择漏洞')
  if (list.length > 500) throw new Error('单次最多批量处理 500 条')
  let changed = 0
  for (const id of list) {
    const exists = db.prepare('SELECT 1 FROM vuln_informations WHERE id = ?').get(id)
    if (!exists) continue
    updateVulnMeta(id, patch, user, { silent: true })
    changed++
  }
  audit(user, 'vuln.batch', `${changed} 条漏洞`, `批量更新字段 ${Object.keys(patch).join(',')}`)
  return { changed }
}

/* ---------- 漏洞导出 ---------- */

const CSV_COLUMNS = [
  ['ID', (v) => v.id],
  ['等级', (v) => v.severity],
  ['漏洞标题', (v) => v.title],
  ['CVE', (v) => v.cve || ''],
  ['来源', (v) => v.source],
  ['处置状态', (v) => v.meta?.status || 'pending'],
  ['优先级', (v) => PRIORITY_LABELS[v.meta?.priority] || '普通'],
  ['截止日期', (v) => v.meta?.due_at || ''],
  ['负责人', (v) => v.meta?.assignee || ''],
  ['处置备注', (v) => v.meta?.note || ''],
  ['已推送', (v) => v.pushed ? '是' : '否'],
  ['披露日期', (v) => v.disclosure || ''],
  ['入库时间', (v) => v.create_time || ''],
  ['更新时间', (v) => v.update_time || ''],
  ['参考链接', (v) => [...(v.references || []), ...(v.github_search || [])]
    .map((x) => typeof x === 'string' ? x : (x?.url || x?.html_url || '')).filter(Boolean).join(' | ')],
  ['描述', (v) => v.description],
  ['KEY', (v) => v.key],
]

function csvCell(value) {
  let s = String(value ?? '').replace(/[\r\n]+/g, ' ')
  // 防止 Excel 将单元格内容当作公式执行
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`
  return `"${s.replace(/"/g, '""')}"`
}

function buildExportRows(params) {
  const orderMap = {
    newest: 'v.id DESC',
    oldest: 'v.id ASC',
    severity: "CASE v.severity WHEN '严重' THEN 4 WHEN '高危' THEN 3 WHEN '中危' THEN 2 WHEN '低危' THEN 1 ELSE 0 END DESC, v.id DESC",
    title: 'v.title ASC',
  }
  const raws = matchingVulns(params, orderMap[params.sort] || orderMap.newest)
  const headers = CSV_COLUMNS.map(([h]) => h)
  const rows = raws.map((raw) => {
    const v = rowToVuln(raw)
    return CSV_COLUMNS.map(([, get]) => String(get(v) ?? '').replace(/[\r\n]+/g, ' '))
  })
  return { headers, rows, count: raws.length }
}

function buildCsv(params) {
  const { headers, rows, count } = buildExportRows(params)
  const lines = [headers.map(csvCell).join(','), ...rows.map((row) => row.map(csvCell).join(','))]
  return { text: `\uFEFF${lines.join('\r\n')}\r\n`, count }
}

function sendCsv(res, text, filename) {
  res.writeHead(200, {
    'Content-Type': 'text/csv; charset=utf-8',
    'Content-Disposition': `attachment; filename="${filename}"`,
    'Access-Control-Allow-Origin': '*',
    'Cache-Control': 'no-store',
  })
  res.end(text)
}

function sendXlsx(res, buffer, filename) {
  res.writeHead(200, {
    'Content-Type': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'Content-Disposition': `attachment; filename="${filename}"`,
    'Access-Control-Allow-Origin': '*',
    'Cache-Control': 'no-store',
  })
  res.end(buffer)
}

/** ZIP 下载：RFC 5987 保留中文文件名，ASCII 回退避免老浏览器乱码。 */
function sendZip(res, buffer, filename) {
  const ascii = filename.replace(/[^\x20-\x7e]/g, '_').replace(/["\\]/g, '_')
  res.writeHead(200, {
    'Content-Type': 'application/zip',
    'Content-Disposition': `attachment; filename="${ascii}.zip"; filename*=UTF-8''${encodeURIComponent(filename + '.zip')}`,
    'Access-Control-Allow-Origin': '*',
    'Cache-Control': 'no-store',
  })
  res.end(buffer)
}

/* ---------- 数据源 ---------- */

const SOURCE_COUNT_KEYS = {
  avd: '阿里云AVD', chaitin: '长亭', nox: '微步', oscs: 'OSCS 开源安全',
  threatbook: '微步', seebug: 'Seebug', struts2: 'Struts2', kev: 'CISA KEV',
  venustech: '启明星辰', nvd: 'NVD', cnvd: 'CNVD',
}

function getSources() {
  const rows = db.prepare('SELECT * FROM web_sources ORDER BY id').all()
  const counts = {}
  for (const r of db.prepare('SELECT key, "from" AS from_url FROM vuln_informations').all()) {
    const s = sourceOf(r.key, r.from_url)
    counts[s] = (counts[s] || 0) + 1
  }
  const configSources = new Set(getConfig().sources)
  return rows.map((r) => ({
    ...r,
    enabled: !!r.enabled,
    in_config: configSources.has(r.name),
    count: counts[SOURCE_COUNT_KEYS[r.name]] || 0,
    created_at: cleanTime(r.created_at) || r.created_at,
    updated_at: cleanTime(r.updated_at) || r.updated_at,
  }))
}

/* ---------- 采集器运行状态 / 运行日志 / 推送记录 / 命令 ---------- */

const CHANNEL_LABELS = {
  DingDing: '钉钉', Lark: '飞书', WechatWork: '企业微信', LanXin: '蓝信',
  Webhook: 'Webhook', Bark: 'Bark', ServerChan: 'Server酱', PushPlus: 'PushPlus',
  WPush: 'WPush', Wpush: 'WPush', Telegram: 'Telegram', Slack: 'Slack',
  CtInternal: '长亭内部',
}

function getCollectorStatus() {
  const r = db.prepare('SELECT * FROM web_collector_status WHERE id = 1').get()
  if (!r) {
    return {
      online: false, state: 'offline', heartbeat_age: null,
      reason: '采集器尚未启动，或运行的版本未启用 Web 桥接',
    }
  }
  const ts = Date.parse(String(r.heartbeat_at || '').replace(' ', 'T'))
  const age = Number.isFinite(ts) ? Math.max(0, Math.floor((Date.now() - ts) / 1000)) : null
  const online = age != null && age <= 15
  return {
    ...r,
    online,
    heartbeat_age: age,
    state: online ? r.state : 'offline',
    reason: online ? '' : '心跳已超时，请检查 watchvuln.exe 是否在运行',
  }
}

function logFilter(params) {
  const where = []
  const args = []
  if (params.q) {
    where.push('message LIKE ?')
    args.push(`%${params.q}%`)
  }
  if (params.level) { where.push('level = ?'); args.push(params.level) }
  if (params.after) { where.push('id > ?'); args.push(Number(params.after) || 0) }
  return { wsql: where.length ? `WHERE ${where.join(' AND ')}` : '', args }
}

function getLogs(params) {
  const { wsql, args } = logFilter(params)
  const total = db.prepare(`SELECT count(*) n FROM web_logs ${wsql}`).get(...args).n
  const { page, pageSize } = pageOf(params, 50)
  const rows = db.prepare(`SELECT id, level, message, created_at FROM web_logs ${wsql}
                           ORDER BY id DESC LIMIT ? OFFSET ?`)
    .all(...args, pageSize, (page - 1) * pageSize)
  return {
    total, page, pageSize,
    items: rows.map((r) => ({ ...r, created_at: cleanTime(r.created_at) || r.created_at })),
  }
}

// 日志中心导出：按当前搜索/等级筛选导出全部匹配记录，不受分页限制。
function getLogsForExport(params) {
  const { wsql, args } = logFilter(params)
  const rows = db.prepare(`SELECT id, level, message, created_at FROM web_logs ${wsql} ORDER BY id ASC`)
    .all(...args)
  return rows.map((r) => ({ id: r.id, level: r.level, message: r.message, created_at: cleanTime(r.created_at) || r.created_at }))
}

function sendJSONDownload(res, text, filename) {
  res.writeHead(200, {
    'Content-Type': 'application/octet-stream; charset=utf-8',
    'Content-Disposition': `attachment; filename="${filename}"`,
    'Access-Control-Allow-Origin': '*',
    'Cache-Control': 'no-store',
  })
  res.end(text)
}

function getPushLogs(params) {
  const where = []
  const args = []
  if (params.q) {
    where.push('(l.title LIKE ? OR l.vuln_key LIKE ? OR l.channel LIKE ? OR l.error LIKE ?)')
    const like = `%${params.q}%`
    args.push(like, like, like, like)
  }
  if (params.severity) { where.push('l.severity = ?'); args.push(params.severity) }
  if (params.status) { where.push('l.status = ?'); args.push(params.status) }
  if (params.channel) { where.push('l.channel = ?'); args.push(params.channel) }
  const wsql = where.length ? `WHERE ${where.join(' AND ')}` : ''
  const rows = db.prepare(`
    SELECT l.*, v.cve AS vuln_cve FROM web_push_logs l
    LEFT JOIN vuln_informations v ON v.key = l.vuln_key
    ${wsql} ORDER BY l.id DESC
  `).all(...args)
  const total = rows.length
  const { page, pageSize } = pageOf(params)
  const start = (page - 1) * pageSize
  return {
    total, page, pageSize, legacy: false,
    items: rows.slice(start, start + pageSize).map((r) => ({
      id: r.id,
      key: r.vuln_key,
      title: r.title,
      severity: r.severity,
      cve: r.vuln_cve || null,
      source: sourceOf(r.vuln_key, null),
      channel: CHANNEL_LABELS[r.channel] || r.channel,
      channel_raw: r.channel,
      kind: r.kind,
      status: r.status,
      error: r.error || '',
      duration_ms: r.duration_ms || 0,
      pushed_at: cleanTime(r.created_at) || r.created_at,
    })),
  }
}

function getLegacyPushes(params) {
  const where = ['v.pushed = 1']
  const args = []
  if (params.q) {
    const like = `%${params.q}%`
    where.push('(v.title LIKE ? OR v.cve LIKE ? OR v.key LIKE ?)')
    args.push(like, like, like)
  }
  if (params.severity) { where.push('v.severity = ?'); args.push(params.severity) }
  const rows = db.prepare(`
    SELECT v.id, v.key, v.title, v.severity, v.cve, v.pushed, v.update_time,
           v.create_time, m.status meta_status
    FROM vuln_informations v
    LEFT JOIN web_vuln_meta m ON m.vuln_id = v.id
    WHERE ${where.join(' AND ')} ORDER BY v.update_time DESC, v.id DESC
  `).all(...args)
  const total = rows.length
  const { page, pageSize } = pageOf(params)
  const start = (page - 1) * pageSize
  return {
    total, page, pageSize, legacy: true,
    items: rows.slice(start, start + pageSize).map((r) => ({
      id: r.id, key: r.key, title: r.title, severity: r.severity,
      cve: r.cve || null, source: sourceOf(r.key, null),
      channel: '历史记录', channel_raw: '', kind: '',
      status: 'success', error: '', duration_ms: 0,
      pushed_at: cleanTime(r.update_time) || cleanTime(r.create_time),
      meta_status: r.meta_status || 'pending',
    })),
  }
}

function getPushes(params) {
  const realCount = db.prepare('SELECT count(*) n FROM web_push_logs').get().n
  if (params.mode === 'legacy') return getLegacyPushes(params)
  if (params.mode === 'real' || realCount > 0) return getPushLogs(params)
  return getLegacyPushes(params)
}

function createCommand(type, payload = {}) {
  const info = db.prepare(`INSERT INTO web_commands (type, payload, status, created_at)
                           VALUES (?, ?, 'pending', ?)`)
    .run(type, JSON.stringify(payload), now())
  return Number(info.lastInsertRowid)
}

function getCommand(id) {
  const r = db.prepare('SELECT id, type, status, result, error, created_at, finished_at FROM web_commands WHERE id = ?')
    .get(Number(id))
  return r ? { ...r, created_at: cleanTime(r.created_at) || r.created_at } : null
}

/* ---------- 巡检历史 ---------- */

function collectRunRow(r) {
  let sources = {}
  try { sources = JSON.parse(r.sources || '{}') } catch { /* 坏数据按空处理 */ }
  return {
    ...r,
    command_id: r.command_id || null,
    duration_ms: r.duration_ms || 0,
    sources,
    started_at: cleanTime(r.started_at) || r.started_at,
    finished_at: cleanTime(r.finished_at) || r.finished_at,
  }
}

function getCollectRuns(params) {
  const where = []
  const args = []
  if (params.trigger) { where.push('trigger = ?'); args.push(params.trigger) }
  if (params.status) { where.push('status = ?'); args.push(params.status) }
  if (params.q) {
    where.push('(CAST(id AS TEXT) LIKE ? OR error LIKE ? OR sources LIKE ?)')
    const like = `%${params.q}%`
    args.push(like, like, like)
  }
  const wsql = where.length ? `WHERE ${where.join(' AND ')}` : ''
  const rows = db.prepare(`SELECT * FROM web_collect_runs ${wsql} ORDER BY id DESC`).all(...args)
  const total = rows.length
  const { page, pageSize } = pageOf(params)
  const start = (page - 1) * pageSize
  return {
    total, page, pageSize,
    items: rows.slice(start, start + pageSize).map(collectRunRow),
    summary: {
      total,
      done: rows.filter((r) => r.status === 'done').length,
      failed: rows.filter((r) => r.status === 'failed').length,
      found: rows.reduce((n, r) => n + r.found, 0),
      pushed: rows.reduce((n, r) => n + r.pushed, 0),
    },
  }
}

function getCollectRun(id) {
  const r = db.prepare('SELECT * FROM web_collect_runs WHERE id = ?').get(Number(id))
  return r ? collectRunRow(r) : null
}

/* ---------- 用户管理 ---------- */

function getUsers(params) {
  const where = []
  const args = []
  if (params.q) {
    where.push('(username LIKE ? OR display_name LIKE ?)')
    const like = `%${params.q}%`
    args.push(like, like)
  }
  if (params.role) { where.push('role = ?'); args.push(params.role) }
  if (params.status) { where.push('status = ?'); args.push(params.status) }
  const wsql = where.length ? `WHERE ${where.join(' AND ')}` : ''
  const rows = db.prepare(`SELECT * FROM web_users ${wsql} ORDER BY id`).all(...args)
  const total = rows.length
  const { page, pageSize } = pageOf(params)
  const start = (page - 1) * pageSize
  return { total, page, pageSize, items: rows.slice(start, start + pageSize).map(publicUser) }
}

/* ---------- 审计日志 ---------- */

function auditFilter(params) {
  const where = []
  const args = []
  if (params.q) {
    where.push('(username LIKE ? OR action LIKE ? OR target LIKE ? OR detail LIKE ?)')
    const like = `%${params.q}%`
    args.push(like, like, like, like)
  }
  if (params.action) { where.push('action = ?'); args.push(params.action) }
  if (params.user_id) { where.push('user_id = ?'); args.push(Number(params.user_id)) }
  return { wsql: where.length ? `WHERE ${where.join(' AND ')}` : '', args }
}

function getAudit(params) {
  const { wsql, args } = auditFilter(params)
  const rows = db.prepare(`SELECT * FROM web_audit_logs ${wsql} ORDER BY id DESC`).all(...args)
  const total = rows.length
  const { page, pageSize } = pageOf(params)
  const start = (page - 1) * pageSize
  return {
    total, page, pageSize,
    items: rows.slice(start, start + pageSize).map((r) => ({
      ...r, created_at: cleanTime(r.created_at) || r.created_at,
    })),
  }
}

function buildAuditCsv(params) {
  const { wsql, args } = auditFilter(params)
  const rows = db.prepare(`SELECT * FROM web_audit_logs ${wsql} ORDER BY id DESC`).all(...args)
  const headers = ['时间', '操作人', '用户ID', '操作', '对象', '详情', '来源 IP']
  const lines = [headers.map(csvCell).join(',')]
  for (const r of rows) {
    lines.push([
      cleanTime(r.created_at) || r.created_at,
      r.username, r.user_id ?? '', r.action, r.target, r.detail, r.ip,
    ].map(csvCell).join(','))
  }
  return { text: `\uFEFF${lines.join('\r\n')}\r\n`, count: rows.length }
}

/* ---------- 路由 ---------- */

export const server = createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`)
  const p = url.pathname
  const params = Object.fromEntries(url.searchParams.entries())
  const method = req.method

  if (method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Credentials': 'true',
      'Access-Control-Allow-Methods': 'GET,POST,PATCH,DELETE,OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
    })
    return res.end()
  }

  try {
    /* --- 公开 --- */
    if (p === '/api/health') return ok(res, { status: 'up', db: DB_PATH, config: CONFIG_PATH })

    if (p === '/api/auth/login' && method === 'POST') {
      const body = await readBody(req)
      const ip = clientIp(req)
      const username = String(body.username || '').trim()
      const guard = checkLoginGuard(username, ip)
      if (guard.blocked) {
        audit({ username }, 'auth.login_blocked', 'auth', `登录已被限速，剩余 ${guard.retry_after} 秒`, ip)
        return fail(res, 429, `登录失败次数过多，请在 ${guard.retry_after} 秒后重试`, {
          code: 'RATE_LIMITED', retry_after: guard.retry_after,
        })
      }
      const user = login(username, body.password, ip)
      if (!user) {
        const { remaining } = noteLoginFailure(username, ip)
        return fail(res, 401,
          remaining > 0 ? `用户名或密码错误，还可尝试 ${remaining} 次` : '登录失败次数过多，账号已临时锁定',
          { code: 'BAD_CREDENTIALS', remaining })
      }
      clearLoginFailures(username, ip)
      setSession(res, user, { ip, userAgent: req.headers['user-agent'] || '' })
      return ok(res, { user })
    }

    /* --- 以下需要登录 --- */
    const user = currentUser(req)
    if (!user) return fail(res, 401, '未登录或会话已过期', { code: 'UNAUTHORIZED' })

    if (p === '/api/auth/me') return ok(res, { user: publicUser(user) })

    if (p === '/api/auth/logout' && method === 'POST') {
      clearSession(req, res, user)
      return ok(res, { ok: true })
    }

    /* --- 会话管理 --- */
    if (p === '/api/auth/sessions' && method === 'GET') {
      const all = hasPerm(user, '*') && params.all === '1'
      return ok(res, {
        items: listSessions(user, { all, currentHash: getSessionHash(req) }),
        policy: { ...getLoginPolicy(), ...getSessionPolicy() },
        scope: all ? 'all' : 'self',
      })
    }
    if (p === '/api/auth/sessions' && method === 'DELETE') {
      const result = revokeOtherSessions(user, getSessionHash(req))
      return ok(res, result)
    }
    let sess = p.match(/^\/api\/auth\/sessions\/([^/]+)$/)
    if (sess && method === 'DELETE') {
      const id = decodeURIComponent(sess[1])
      const result = revokeSession(id, user, getSessionHash(req))
      if (!result.ok) return fail(res, result.reason === 'forbidden' ? 403 : 404,
        result.reason === 'forbidden' ? '只能吊销自己的会话' : '会话不存在')
      if (id === getSessionHash(req)) {
        res.setHeader('Set-Cookie', `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`)
      }
      return ok(res, result)
    }

    /* --- 登录防护 --- */
    if (p === '/api/security/policy' && method === 'GET') {
      return ok(res, { ...getLoginPolicy(), ...getSessionPolicy() })
    }
    if (p === '/api/security/login-attempts' && method === 'GET') {
      if (!permit(user, 'user.read', res)) return
      return ok(res, { items: listLoginAttempts(), policy: getLoginPolicy() })
    }
    let attempt = p.match(/^\/api\/security\/login-attempts\/([^/]+)$/)
    if (attempt && method === 'DELETE') {
      if (!hasPerm(user, '*')) return fail(res, 403, '仅管理员可解除登录限制')
      const bucket = decodeURIComponent(attempt[1])
      return ok(res, { ok: unlockLoginAttempt(bucket, user) })
    }

    if (p === '/api/auth/change-password' && method === 'POST') {
      const body = await readBody(req)
      const row = db.prepare('SELECT password_hash FROM web_users WHERE id = ?').get(user.id)
      if (!verifyPassword(body.old_password || '', row.password_hash)) return fail(res, 400, '原密码不正确')
      const next = String(body.new_password || '')
      if (next.length < 6) return fail(res, 400, '新密码至少 6 位')
      db.prepare('UPDATE web_users SET password_hash = ?, updated_at = ? WHERE id = ?')
        .run(hashPassword(next), now(), user.id)
      db.prepare('DELETE FROM web_sessions WHERE user_id = ?').run(user.id)
      audit(user, 'password.change', 'self', '修改密码')
      return ok(res, { ok: true })
    }

    /* --- 总览 --- */
    if (p === '/api/overview') return ok(res, getOverview())

    /* --- 漏洞 --- */
    if (p === '/api/vulns' && method === 'GET') {
      if (!permit(user, 'vuln.read', res)) return
      return ok(res, getVulns(params))
    }
    if (p === '/api/vulns/export' && method === 'GET') {
      if (!permit(user, 'vuln.read', res)) return
      const { text, count } = buildCsv(params)
      audit(user, 'vuln.export', 'vuln_informations', `导出 ${count} 条漏洞`)
      const d = new Date()
      const p2 = (n) => String(n).padStart(2, '0')
      return sendCsv(res, text, `watchvuln-${d.getFullYear()}${p2(d.getMonth() + 1)}${p2(d.getDate())}-${p2(d.getHours())}${p2(d.getMinutes())}.csv`)
    }
    if (p === '/api/vulns/export-xlsx' && method === 'GET') {
      if (!permit(user, 'vuln.read', res)) return
      const { headers, rows, count } = buildExportRows(params)
      const buffer = createXlsx({ headers, rows, sheetName: '漏洞列表' })
      audit(user, 'vuln.export-xlsx', 'vuln_informations', `导出 ${count} 条漏洞 XLSX`)
      const d = new Date()
      const p2 = (n) => String(n).padStart(2, '0')
      return sendXlsx(res, buffer, `watchvuln-${d.getFullYear()}${p2(d.getMonth() + 1)}${p2(d.getDate())}-${p2(d.getHours())}${p2(d.getMinutes())}.xlsx`)
    }
    if (p === '/api/vulns/batch' && method === 'POST') {
      if (!permit(user, 'vuln.write', res)) return
      const body = await readBody(req)
      try {
        return ok(res, batchUpdateVulns(body.ids, body.patch || {}, user))
      } catch (e) {
        return fail(res, 400, e.message)
      }
    }
    let m = p.match(/^\/api\/vulns\/(\d+)$/)
    if (m && method === 'GET') {
      if (!permit(user, 'vuln.read', res)) return
      const v = getVuln(m[1])
      if (!v) return fail(res, 404, '漏洞不存在')
      return ok(res, { ...v, worklog: getWorklog(m[1]) })
    }
    m = p.match(/^\/api\/vulns\/(\d+)\/meta$/)
    if (m && method === 'PATCH') {
      if (!permit(user, 'vuln.write', res)) return
      const body = await readBody(req)
      return ok(res, updateVulnMeta(m[1], body, user))
    }
    m = p.match(/^\/api\/vulns\/(\d+)\/worklog$/)
    if (m && method === 'GET') {
      if (!permit(user, 'vuln.read', res)) return
      return ok(res, { items: getWorklog(m[1]) })
    }
    m = p.match(/^\/api\/vulns\/(\d+)\/comments$/)
    if (m && method === 'POST') {
      if (!permit(user, 'vuln.write', res)) return
      const body = await readBody(req)
      try {
        return ok(res, { items: addComment(m[1], body.text, user) })
      } catch (e) {
        return fail(res, 400, e.message)
      }
    }

    /* --- 数据源 --- */
    if (p === '/api/sources' && method === 'GET') {
      if (!permit(user, 'source.read', res)) return
      return ok(res, { items: getSources() })
    }
    m = p.match(/^\/api\/sources\/(\d+)$/)
    if (m && method === 'PATCH') {
      if (!permit(user, 'source.write', res)) return
      const body = await readBody(req)
      const enabled = body.enabled ? 1 : 0
      db.prepare('UPDATE web_sources SET enabled = ?, updated_at = ? WHERE id = ?')
        .run(enabled, now(), Number(m[1]))
      const src = db.prepare('SELECT name FROM web_sources WHERE id = ?').get(Number(m[1]))
      // 同步写回 config.yaml
      const cfg = getConfig()
      const sources = cfg.sources.filter((s) => s !== src?.name)
      if (enabled) sources.push(src?.name)
      updateConfig({ sources })
      audit(user, 'source.toggle', src?.name || `source#${m[1]}`, enabled ? '启用' : '停用')
      return ok(res, { ok: true })
    }
    if (p === '/api/sources/sync' && method === 'POST') {
      if (!permit(user, 'source.write', res)) return
      const cfg = getConfig()
      const insert = db.prepare(`INSERT OR IGNORE INTO web_sources (name, label, enabled, created_at, updated_at)
                                 VALUES (?, ?, 1, ?, ?)`)
      for (const name of cfg.sources) insert.run(name, SOURCE_LABELS[name] || name, now(), now())
      audit(user, 'source.sync', 'config.yaml', '同步数据源')
      return ok(res, { items: getSources() })
    }

    /* --- 采集器运行状态与日志 --- */
    if (p === '/api/collector/status' && method === 'GET') {
      if (!permit(user, 'push.read', res)) return
      return ok(res, getCollectorStatus())
    }
    if (p === '/api/collector/collect' && method === 'POST') {
      if (!permit(user, 'source.write', res)) return
      await readBody(req)
      const status = getCollectorStatus()
      if (!status.online) return fail(res, 409, '采集器离线，无法下发巡检命令。请先启动 watchvuln.exe')
      const busy = db.prepare(`SELECT id, status FROM web_commands
                               WHERE type='collect_now' AND status IN ('pending','running') ORDER BY id DESC LIMIT 1`).get()
      if (busy) return fail(res, 409, `已有巡检任务在队列中（#${busy.id} ${busy.status}）`, { command_id: busy.id })
      const id = createCommand('collect_now', {})
      audit(user, 'collector.collect', 'watchvuln', `手动触发巡检 #${id}`)
      return ok(res, { id, status: 'pending' })
    }
    if (p === '/api/logs' && method === 'GET') {
      if (!permit(user, 'audit.read', res)) return
      return ok(res, getLogs(params))
    }
    if (p === '/api/logs/export' && method === 'GET') {
      if (!permit(user, 'audit.read', res)) return
      const items = getLogsForExport(params)
      const stamp = new Date().toISOString().replace(/[:.]/g, '-')
      return sendJSONDownload(res, `${JSON.stringify(items, null, 2)}\n`, `watchvuln-logs-${stamp}.json`)
    }
    if (p === '/api/collect-runs' && method === 'GET') {
      if (!permit(user, 'push.read', res)) return
      return ok(res, getCollectRuns(params))
    }
    let run = p.match(/^\/api\/collect-runs\/(\d+)$/)
    if (run && method === 'GET') {
      if (!permit(user, 'push.read', res)) return
      const item = getCollectRun(run[1])
      return item ? ok(res, item) : fail(res, 404, '巡检记录不存在')
    }

    /* --- 推送记录 --- */
    if (p === '/api/pushes' && method === 'GET') {
      if (!permit(user, 'push.read', res)) return
      return ok(res, getPushes(params))
    }

    /* --- 测试推送（Web 下发命令，由 Go 采集器执行） --- */
    if (p === '/api/pushers/test' && method === 'POST') {
      if (!hasPerm(user, '*')) return fail(res, 403, '仅管理员可测试推送')
      await readBody(req)
      const id = createCommand('test_push', {})
      audit(user, 'pusher.test', 'config.yaml', `触发测试推送 #${id}`)
      return ok(res, { id, status: 'pending' })
    }
    let cmd = p.match(/^\/api\/commands\/(\d+)$/)
    if (cmd && method === 'GET') {
      if (!permit(user, 'push.read', res)) return
      const item = getCommand(cmd[1])
      return item ? ok(res, item) : fail(res, 404, '命令不存在')
    }

    /* --- 用户管理 --- */
    if (p === '/api/users' && method === 'GET') {
      if (!permit(user, 'user.read', res)) return
      return ok(res, getUsers(params))
    }
    if (p === '/api/users' && method === 'POST') {
      if (!hasPerm(user, '*')) return fail(res, 403, '仅管理员可创建用户')
      const body = await readBody(req)
      const username = String(body.username || '').trim()
      if (!/^[a-zA-Z0-9_.-]{2,32}$/.test(username)) return fail(res, 400, '用户名需为 2-32 位字母、数字、_ . -')
      if (db.prepare('SELECT 1 FROM web_users WHERE username = ?').get(username)) return fail(res, 400, '用户名已存在')
      if (!['admin', 'operator', 'viewer'].includes(body.role)) return fail(res, 400, '角色无效')
      if (String(body.password || '').length < 6) return fail(res, 400, '密码至少 6 位')
      const result = db.prepare(`INSERT INTO web_users (username, password_hash, role, display_name, status, created_at, updated_at)
                                 VALUES (?, ?, ?, ?, 'active', ?, ?)`)
        .run(username, hashPassword(body.password), body.role, body.display_name || '', now(), now())
      audit(user, 'user.create', username, `角色=${body.role}`)
      return ok(res, publicUser(db.prepare('SELECT * FROM web_users WHERE id = ?').get(result.lastInsertRowid)))
    }
    m = p.match(/^\/api\/users\/(\d+)$/)
    if (m && method === 'PATCH') {
      if (!hasPerm(user, '*')) return fail(res, 403, '仅管理员可修改用户')
      const body = await readBody(req)
      const target = db.prepare('SELECT * FROM web_users WHERE id = ?').get(Number(m[1]))
      if (!target) return fail(res, 404, '用户不存在')
      const role = body.role || target.role
      const status = body.status || target.status
      if (role === 'admin' && status === 'disabled') {
        const admins = db.prepare("SELECT count(*) n FROM web_users WHERE role = 'admin' AND status = 'active'").get().n
        if (admins <= 1) return fail(res, 400, '不能禁用最后一个启用状态的管理员')
      }
      db.prepare('UPDATE web_users SET role = ?, display_name = ?, status = ?, updated_at = ? WHERE id = ?')
        .run(role, body.display_name ?? target.display_name, status, now(), Number(m[1]))
      audit(user, 'user.update', target.username, `角色=${role} 状态=${status}`)
      return ok(res, publicUser(db.prepare('SELECT * FROM web_users WHERE id = ?').get(Number(m[1]))))
    }
    if (m && method === 'DELETE') {
      if (!hasPerm(user, '*')) return fail(res, 403, '仅管理员可删除用户')
      const target = db.prepare('SELECT * FROM web_users WHERE id = ?').get(Number(m[1]))
      if (!target) return fail(res, 404, '用户不存在')
      if (target.id === user.id) return fail(res, 400, '不能删除当前登录账号')
      if (target.role === 'admin') {
        const admins = db.prepare("SELECT count(*) n FROM web_users WHERE role = 'admin'").get().n
        if (admins <= 1) return fail(res, 400, '不能删除最后一个管理员')
      }
      db.prepare('DELETE FROM web_sessions WHERE user_id = ?').run(target.id)
      db.prepare('DELETE FROM web_users WHERE id = ?').run(target.id)
      audit(user, 'user.delete', target.username, '')
      return ok(res, { ok: true })
    }
    m = p.match(/^\/api\/users\/(\d+)\/reset-password$/)
    if (m && method === 'POST') {
      if (!hasPerm(user, '*')) return fail(res, 403, '仅管理员可重置密码')
      const body = await readBody(req)
      const next = String(body.password || '')
      if (next.length < 6) return fail(res, 400, '新密码至少 6 位')
      const target = db.prepare('SELECT username FROM web_users WHERE id = ?').get(Number(m[1]))
      if (!target) return fail(res, 404, '用户不存在')
      db.prepare('UPDATE web_users SET password_hash = ?, updated_at = ? WHERE id = ?')
        .run(hashPassword(next), now(), Number(m[1]))
      db.prepare('DELETE FROM web_sessions WHERE user_id = ?').run(Number(m[1]))
      audit(user, 'user.reset-password', target.username, '')
      return ok(res, { ok: true })
    }

    /* --- 系统设置 --- */
    if (p === '/api/settings' && method === 'GET') {
      if (!permit(user, 'settings.read', res)) return
      return ok(res, getConfig({ reveal: hasPerm(user, '*') }))
    }
    if (p === '/api/settings' && method === 'PATCH') {
      if (!hasPerm(user, '*')) return fail(res, 403, '仅管理员可修改系统设置')
      const body = await readBody(req)
      const next = updateConfig(body)
      audit(user, 'settings.update', 'config.yaml', `interval=${next.interval}`)
      return ok(res, next)
    }

    /* --- 推送渠道 --- */
    if (p === '/api/pusher-types' && method === 'GET') {
      return ok(res, { items: PUSHER_TYPES })
    }
    if (p === '/api/pushers' && method === 'GET') {
      if (!permit(user, 'settings.read', res)) return
      return ok(res, { items: getPushers({ reveal: hasPerm(user, '*') }) })
    }
    if (p === '/api/pushers' && method === 'POST') {
      if (!hasPerm(user, '*')) return fail(res, 403, '仅管理员可修改推送渠道')
      const body = await readBody(req)
      const items = getPushers({ reveal: true }).map((x) => ({ ...x }))
      delete body.index
      delete body.label
      items.push(body)
      setPushers(items)
      audit(user, 'pusher.create', body.type || 'unknown', '新增推送渠道')
      return ok(res, { items: getPushers({ reveal: hasPerm(user, '*') }) })
    }
    m = p.match(/^\/api\/pushers\/(\d+)$/)
    if (m) {
      const idx = Number(m[1])
      const items = getPushers({ reveal: true }).map((x) => ({ ...x }))
      if (!items[idx]) return fail(res, 404, '推送渠道不存在')
      if (method === 'PATCH') {
        if (!hasPerm(user, '*')) return fail(res, 403, '仅管理员可修改推送渠道')
        const body = await readBody(req)
        const merged = { ...items[idx], ...body }
        delete merged.index
        delete merged.label
        items[idx] = merged
        setPushers(items)
        audit(user, 'pusher.update', merged.type || 'unknown', '更新推送渠道')
        return ok(res, { items: getPushers({ reveal: hasPerm(user, '*') }) })
      }
      if (method === 'DELETE') {
        if (!hasPerm(user, '*')) return fail(res, 403, '仅管理员可删除推送渠道')
        const removed = items.splice(idx, 1)[0]
        if (!items.length) return fail(res, 400, '至少需要保留一个推送渠道')
        setPushers(items)
        audit(user, 'pusher.delete', removed.type || 'unknown', '删除推送渠道')
        return ok(res, { items: getPushers({ reveal: hasPerm(user, '*') }) })
      }
    }

    /* --- config.yaml 原文 --- */
    if (p === '/api/config/raw' && method === 'GET') {
      if (!permit(user, 'settings.read', res)) return
      return ok(res, getRawConfig())
    }
    if (p === '/api/config/raw' && method === 'PUT') {
      if (!hasPerm(user, '*')) return fail(res, 403, '仅管理员可修改配置文件')
      const body = await readBody(req)
      const result = saveRawConfig(body.text)
      if (!result.ok) return fail(res, 400, result.error, { backup: result.backup })
      audit(user, 'config.raw-save', 'config.yaml', '通过原文编辑器保存配置')
      return ok(res, result)
    }
    if (p === '/api/config/restore' && method === 'POST') {
      if (!hasPerm(user, '*')) return fail(res, 403, '仅管理员可恢复配置')
      const result = restoreBackup()
      if (!result.ok) return fail(res, 400, result.error)
      audit(user, 'config.restore', 'config.yaml', '从备份恢复配置')
      return ok(res, result)
    }

    /* --- 数据库备份与恢复 --- */
    if (p === '/api/backups' && method === 'GET') {
      if (!permit(user, 'settings.read', res)) return
      return ok(res, listBackups())
    }
    if (p === '/api/backups' && method === 'POST') {
      if (!hasPerm(user, '*')) return fail(res, 403, '仅管理员可创建备份')
      const body = await readBody(req)
      return ok(res, createBackup(user, body.note || ''))
    }
    let bak = p.match(/^\/api\/backups\/([^/]+)$/)
    if (bak && method === 'GET') {
      if (!permit(user, 'settings.read', res)) return
      const file = backupPath(decodeURIComponent(bak[1]))
      if (!file || !fs.existsSync(file)) return fail(res, 404, '备份不存在')
      const stat = fs.statSync(file)
      res.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Content-Disposition': `attachment; filename="${path.basename(file)}"`,
        'Content-Length': stat.size,
        'Cache-Control': 'no-store',
      })
      return res.end(fs.readFileSync(file))
    }
    if (bak && method === 'DELETE') {
      if (!hasPerm(user, '*')) return fail(res, 403, '仅管理员可删除备份')
      deleteBackup(decodeURIComponent(bak[1]), user)
      return ok(res, listBackups())
    }
    bak = p.match(/^\/api\/backups\/([^/]+)\/restore$/)
    if (bak && method === 'POST') {
      if (!hasPerm(user, '*')) return fail(res, 403, '仅管理员可恢复数据库')
      await readBody(req)
      const status = getCollectorStatus()
      if (status.online) return fail(res, 409, '请先停止 watchvuln.exe 再恢复数据库，避免采集器写入冲突')
      const result = restoreDatabase(decodeURIComponent(bak[1]), user)
      return ok(res, result)
    }

    /* --- 审计日志 --- */
    if (p === '/api/audit' && method === 'GET') {
      if (!permit(user, 'audit.read', res)) return
      return ok(res, getAudit(params))
    }
    if (p === '/api/audit/export' && method === 'GET') {
      if (!permit(user, 'audit.read', res)) return
      const { text, count } = buildAuditCsv(params)
      audit(user, 'audit.export', 'web_audit_logs', `导出 ${count} 条审计日志`)
      const d = new Date()
      const p2 = (n) => String(n).padStart(2, '0')
      return sendCsv(res, text, `watchvuln-audit-${d.getFullYear()}${p2(d.getMonth() + 1)}${p2(d.getDate())}-${p2(d.getHours())}${p2(d.getMinutes())}.csv`)
    }
    if (p === '/api/system/audit-retention' && method === 'GET') {
      if (!permit(user, 'audit.read', res)) return
      return ok(res, getAuditRetention())
    }
    if (p === '/api/system/audit-retention/prune' && method === 'POST') {
      if (!hasPerm(user, '*')) return fail(res, 403, '仅管理员可清理审计日志')
      const removed = pruneAuditLogs()
      audit(user, 'audit.prune', 'web_audit_logs', `清理 ${removed} 条过期审计日志`)
      return ok(res, { removed, ...getAuditRetention() })
    }
    if (p === '/api/actions') {
      const rows = db.prepare('SELECT DISTINCT action FROM web_audit_logs ORDER BY action').all()
      return ok(res, { items: rows.map((r) => r.action) })
    }

    /* --- AI 情报 --- */
    // 手动触发 AI 深度报告初始化：写命令由 Go 采集器轮询执行（与「立即巡检」同一通道）。
    if (p === '/api/ai/bootstrap' && method === 'POST') {
      if (!permit(user, 'vuln.write', res)) return
      const body = await readBody(req)
      const status = getCollectorStatus()
      if (!status.online) return fail(res, 409, '采集器离线，无法下发 AI 初始化命令。请先在「运行状态」确认采集器在线')
      const busy = db.prepare(`SELECT id, status FROM web_commands
                               WHERE type='ai_bootstrap' AND status IN ('pending','running') ORDER BY id DESC LIMIT 1`).get()
      if (busy) return fail(res, 409, `已有 AI 初始化任务在执行中（#${busy.id} ${busy.status}）`, { command_id: busy.id })
      const rawMax = Number(body.max_docs)
      const maxDocs = Number.isFinite(rawMax) && rawMax > 0 ? Math.min(Math.floor(rawMax), 1000) : 20
      const rawScan = Number(body.max_scan)
      const maxScan = Number.isFinite(rawScan) && rawScan > 0 ? Math.min(Math.floor(rawScan), 100000) : 0
      const id = createCommand('ai_bootstrap', { max_docs: maxDocs, max_scan: maxScan, force: body.force === true })
      audit(user, 'ai.bootstrap', 'watchvuln', `手动触发 AI 报告初始化 #${id}（最多 ${maxDocs} 份）`)
      return ok(res, { id, status: 'pending' })
    }
    if (p === '/api/ai/docs' && method === 'GET') {
      if (!permit(user, 'vuln.read', res)) return
      return ok(res, getAIDocs(params))
    }
    // 批量导出 AI 报告 ZIP：勾选优先（ids），否则按当前筛选条件导出全部
    if (p === '/api/ai/docs/export' && method === 'GET') {
      if (!permit(user, 'vuln.read', res)) return
      const rawIds = String(params.ids || '')
      const ids = [...new Set(rawIds.split(',').map(Number)
        .filter((id) => Number.isInteger(id) && id > 0))].slice(0, 1000)
      let rows
      if (ids.length) {
        const marks = ids.map(() => '?').join(',')
        rows = db.prepare(`SELECT * FROM web_ai_docs WHERE id IN (${marks}) ORDER BY id DESC`).all(...ids)
      } else {
        const { wsql, args } = aiDocFilter(params)
        rows = db.prepare(`SELECT * FROM web_ai_docs ${wsql} ORDER BY id DESC LIMIT 1000`).all(...args)
      }
      if (!rows.length) return fail(res, 404, '没有符合筛选条件的 AI 报告可导出')
      const files = buildAIDocExportFiles(rows)
      audit(user, 'ai.doc-export', 'ai-docs', `导出 ${rows.length} 份报告 ZIP${ids.length ? '（勾选）' : '（筛选条件）'}`)
      return sendZip(res, createZip(files), '漏洞报告')
    }
    if (p === '/api/ai/stats' && method === 'GET') {
      if (!permit(user, 'vuln.read', res)) return
      return ok(res, getAIStats())
    }
    if (p === '/api/ai/config' && method === 'GET') {
      if (!permit(user, 'settings.read', res)) return
      return ok(res, getAIFilter({ reveal: hasPerm(user, '*') }))
    }
    if (p === '/api/ai/config' && method === 'PATCH') {
      if (!hasPerm(user, '*')) return fail(res, 403, '仅管理员可修改 AI 配置')
      const body = await readBody(req)
      const next = setAIFilter(body)
      audit(user, 'ai.config-update', 'config.yaml', `ai_filter.enabled=${next.enabled}`)
      return ok(res, next)
    }
    if (p === '/api/ai/test' && method === 'POST') {
      if (!hasPerm(user, '*')) return fail(res, 403, '仅管理员可测试模型连通性')
      const body = await readBody(req)
      const cfg = { ...getAIFilter({ reveal: true }), ...(body || {}) }
      const endpoint = aiEndpoint(cfg.base_url)
      if (!endpoint) return fail(res, 400, '请先填写模型地址 base_url')
      const controller = new AbortController()
      const timeout = setTimeout(() => controller.abort(), Math.min(Number(cfg.timeout_sec) || 30, 60) * 1000)
      try {
        const resp = await fetch(endpoint, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(cfg.api_key ? { Authorization: `Bearer ${cfg.api_key}` } : {}),
          },
          body: JSON.stringify({
            model: cfg.model || 'qwen2.5:14b',
            messages: [{ role: 'user', content: '请只回复 OK' }],
            max_tokens: 16,
          }),
          signal: controller.signal,
        })
        const text = (await resp.text()).slice(0, 500)
        if (!resp.ok) return fail(res, 502, `模型返回 HTTP ${resp.status}: ${text}`)
        return ok(res, { endpoint, status: resp.status, preview: text })
      } catch (err) {
        return fail(res, 502, `模型连接失败: ${err.message || err}`)
      } finally {
        clearTimeout(timeout)
      }
    }
    /* --- AI 文档审核 --- */
    if (p === '/api/ai/docs/batch-review' && method === 'POST') {
      if (!permit(user, 'vuln.write', res)) return
      const body = await readBody(req)
      const next = AI_REVIEW_STATUS[body.action]
      if (!next) return fail(res, 400, '审核动作只能是 approve 或 reject')
      const ids = [...new Set((Array.isArray(body.ids) ? body.ids : [])
        .map(Number).filter((id) => Number.isInteger(id) && id > 0))]
      if (!ids.length) return fail(res, 400, '请先选择要审核的文档')
      const note = String(body.note || '').trim().slice(0, 2000)
      const ts = now()
      const sync = body.action === 'approve' ? 'pending' : 'not_synced'
      const stmt = db.prepare(`UPDATE web_ai_docs
        SET review_status=?, reviewer=?, review_note=?, reviewed_at=?, sync_status=?, updated_at=? WHERE id=?`)
      let updated = 0
      db.exec('BEGIN IMMEDIATE')
      try {
        for (const id of ids) updated += stmt.run(next, user.username || '', note, ts, sync, ts, id).changes
        db.exec('COMMIT')
      } catch (err) {
        db.exec('ROLLBACK')
        return fail(res, 500, `批量审核失败: ${err.message || err}`)
      }
      audit(user, `ai.doc-batch-${body.action}`, 'ai-docs', `${updated} 条 · ${ids.join(',')}${note ? ' · ' + note : ''}`)
      return ok(res, { updated, ids, action: body.action })
    }

    m = p.match(/^\/api\/ai\/docs\/(\d+)\/review$/)
    if (m && method === 'POST') {
      if (!permit(user, 'vuln.write', res)) return
      const id = Number(m[1])
      const row = db.prepare('SELECT * FROM web_ai_docs WHERE id = ?').get(id)
      if (!row) return fail(res, 404, '情报文档不存在')
      const body = await readBody(req)
      const next = AI_REVIEW_STATUS[body.action]
      if (!next) return fail(res, 400, '审核动作只能是 approve 或 reject')
      const note = String(body.note || '').trim().slice(0, 2000)
      const ts = now()
      const sync = body.action === 'approve' ? 'pending' : 'not_synced'
      db.prepare(`UPDATE web_ai_docs
        SET review_status=?, reviewer=?, review_note=?, reviewed_at=?, sync_status=?, updated_at=? WHERE id=?`)
        .run(next, user.username || '', note, ts, sync, ts, id)
      audit(user, `ai.doc-${body.action}`, `ai-doc:${id}`, `${row.cve || row.vuln_key}${note ? ' · ' + note : ''}`)
      return ok(res, aiDocRow(db.prepare('SELECT * FROM web_ai_docs WHERE id = ?').get(id)))
    }

    m = p.match(/^\/api\/ai\/docs\/(\d+)$/)
    if (m && method === 'PATCH') {
      if (!permit(user, 'vuln.write', res)) return
      const id = Number(m[1])
      const row = db.prepare('SELECT * FROM web_ai_docs WHERE id = ?').get(id)
      if (!row) return fail(res, 404, '情报文档不存在')
      if (row.review_status !== 'pending') return fail(res, 409, '该文档已审核，锁定不可编辑')
      const body = await readBody(req)
      const patch = body.doc && typeof body.doc === 'object' ? body.doc : {}
      const current = parseJSON(row.doc_json, {})
      const nextDoc = {}
      for (const [key] of AI_DOC_FIELDS) {
        nextDoc[key] = patch[key] === undefined ? String(current[key] ?? '') : String(patch[key]).slice(0, 20000)
      }
      // 保留 POC 来源标记与参考链接（编辑正文时不应丢失 AI 生成标注）
      for (const key of AI_DOC_BOOL_FIELDS) {
        nextDoc[key] = patch[key] === undefined ? !!current[key] : !!patch[key]
      }
      for (const key of AI_DOC_LIST_FIELDS) {
        const src = patch[key] === undefined ? current[key] : patch[key]
        nextDoc[key] = Array.isArray(src) ? src.slice(0, 30).map(String) : []
      }
      if (!nextDoc.name.trim()) return fail(res, 400, '漏洞名称不能为空')
      const markdown = renderAIDocMarkdown(nextDoc, row)
      const synced = syncAIDocFile(row, markdown)
      const ts = now()
      db.prepare(`UPDATE web_ai_docs SET doc_json=?, doc_markdown=?, doc_version=doc_version+1, updated_at=? WHERE id=?`)
        .run(JSON.stringify(nextDoc), markdown, ts, id)
      audit(user, 'ai.doc-update', `ai-doc:${id}`,
        `v${row.doc_version || 1} → v${(Number(row.doc_version) || 1) + 1}${synced.ok ? ' · 文件已同步' : ` · ${synced.reason}`}`)
      return ok(res, {
        ...aiDocRow(db.prepare('SELECT * FROM web_ai_docs WHERE id = ?').get(id)),
        file_sync: synced,
      })
    }

    m = p.match(/^\/api\/ai\/docs\/(\d+)\/download$/)
    if (m && method === 'GET') {
      if (!permit(user, 'vuln.read', res)) return
      const row = db.prepare('SELECT * FROM web_ai_docs WHERE id = ?').get(Number(m[1]))
      if (!row) return fail(res, 404, '情报文档不存在')
      // 单个下载：产品名.zip，解压后为 产品名/产品名-漏洞名-编号.md
      const product = aiDocProduct(row)
      const files = buildAIDocExportFiles([row], { root: '' })
      audit(user, 'ai.doc-download', `ai-doc:${row.id}`, `${product} / ${row.cve || row.vuln_key}`)
      return sendZip(res, createZip(files), product)
    }
    m = p.match(/^\/api\/ai\/docs\/(\d+)$/)
    if (m && method === 'GET') {
      if (!permit(user, 'vuln.read', res)) return
      const row = db.prepare('SELECT * FROM web_ai_docs WHERE id = ?').get(Number(m[1]))
      if (!row) return fail(res, 404, '情报文档不存在')
      return ok(res, aiDocRow(row))
    }

    /* --- 深层报表 --- */
    if (p === '/api/reports' && method === 'GET') {
      if (!permit(user, 'vuln.read', res)) return
      return ok(res, getReports(params))
    }

    /* --- 系统信息 --- */
    if (p === '/api/system/schema' && method === 'GET') {
      if (!permit(user, 'settings.read', res)) return
      return ok(res, getSchemaInfo())
    }
    if (p === '/api/system/backup-schedule' && method === 'GET') {
      if (!permit(user, 'settings.read', res)) return
      return ok(res, getBackupSchedule())
    }
    if (p === '/api/system/backup-schedule/run' && method === 'POST') {
      if (!hasPerm(user, '*')) return fail(res, 403, '仅管理员可触发自动备份')
      return ok(res, runBackupNow())
    }

    return fail(res, 404, 'not found')
  } catch (err) {
    console.error('[api] error:', err)
    return fail(res, 500, String(err.message || err))
  }
})

export function startServer() {
  pruneSessions()
  setInterval(pruneSessions, 60 * 60 * 1000).unref()
  pruneAuditLogs()
  setInterval(() => pruneAuditLogs(), 24 * 60 * 60 * 1000).unref()
  const backupSchedule = startBackupScheduler()
  const HOST = process.env.HOST || '127.0.0.1'
  server.listen(PORT, HOST, () => {
    console.log(`[api] WatchVuln 控制台 API: http://${HOST}:${PORT}`)
    console.log(`[api] 数据库: ${DB_PATH}`)
    console.log(`[api] 配置文件: ${CONFIG_PATH}`)
    console.log(`[api] 自动备份: ${backupSchedule.enabled
      ? (backupSchedule.mode === 'interval'
        ? `每 ${backupSchedule.interval_minutes} 分钟，保留 ${backupSchedule.keep} 份`
        : `每日 ${backupSchedule.time}，保留 ${backupSchedule.keep} 份`)
      : '已禁用'}`)
  })
  server.on('close', stopBackupScheduler)
  return server
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)
if (isMain) startServer()

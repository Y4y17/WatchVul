/**
 * WatchVuln 控制台 API 集成测试
 * ---------------------------------------------------------------
 * 使用临时 SQLite + 临时 config.yaml，覆盖认证、登录限速、会话治理与 schema 版本。
 * 运行：npm test
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'watchvuln-api-'))
process.env.VULN_DB = path.join(tmp, 'test.sqlite3')
process.env.WV_CONFIG = path.join(tmp, 'config.yaml')
fs.writeFileSync(process.env.WV_CONFIG, 'sources: []\ninterval: 10m\npusher:\n  - type: webhook\n    url: http://127.0.0.1/test\n')
const bootstrap = new DatabaseSync(process.env.VULN_DB)
bootstrap.close()

const { db, getSchemaInfo } = await import('./db.js')
db.exec(`
CREATE TABLE IF NOT EXISTS vuln_informations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT '',
  cve TEXT NOT NULL DEFAULT '',
  key TEXT NOT NULL DEFAULT '',
  "from" TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  create_time TEXT NOT NULL DEFAULT '',
  pushed INTEGER NOT NULL DEFAULT 0,
  cvss_score REAL NOT NULL DEFAULT 0,
  cvss_vector TEXT NOT NULL DEFAULT '',
  cpe TEXT NOT NULL DEFAULT '',
  poc TEXT NOT NULL DEFAULT ''
);
`)
db.prepare(`INSERT INTO vuln_informations (title, severity, cve, key, cvss_score, cvss_vector, cpe, poc)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
  .run('测试漏洞', '高危', 'CVE-2026-0001', 'CVE-2026-0001_NVD', 9.8,
    'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    JSON.stringify([{ vendor: 'apache', product: 'http_server' }]),
    JSON.stringify(['https://github.com/org/repo-exploit']))
const { server } = await import('./api.js')

await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
const base = `http://127.0.0.1:${server.address().port}/api`

function cookieOf(res) {
  const cookies = res.headers.getSetCookie?.() || []
  return cookies.map((c) => c.split(';')[0]).join('; ') || ''
}

async function call(urlPath, { method = 'GET', body, cookie } = {}) {
  const res = await fetch(base + urlPath, {
    method,
    headers: {
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...(cookie ? { Cookie: cookie } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  const json = await res.json().catch(() => null)
  return { status: res.status, json, cookie: cookieOf(res) }
}

test('API 集成：认证 / 限速 / 会话 / schema', async (t) => {
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve))
    db.close()
    fs.rmSync(tmp, { recursive: true, force: true })
  })

  const health = await call('/health')
  assert.equal(health.status, 200)
  assert.equal(health.json.data.status, 'up')

  const unauthorized = await call('/overview')
  assert.equal(unauthorized.status, 401)

  // 15 分钟窗口内连续 5 次失败后，第 6 次被锁定
  for (let i = 0; i < 5; i += 1) {
    const bad = await call('/auth/login', {
      method: 'POST', body: { username: 'baduser', password: 'wrong' },
    })
    assert.equal(bad.status, 401)
  }
  const locked = await call('/auth/login', {
    method: 'POST', body: { username: 'baduser', password: 'wrong' },
  })
  assert.equal(locked.status, 429)
  assert.equal(locked.json.code, 'RATE_LIMITED')
  assert.ok(locked.json.retry_after > 0)

  const login = await call('/auth/login', {
    method: 'POST', body: { username: 'admin', password: 'admin123' },
  })
  assert.equal(login.status, 200)
  assert.equal(login.json.data.user.username, 'admin')
  const cookie = login.cookie
  assert.ok(cookie.startsWith('wv_session='))

  const me = await call('/auth/me', { cookie })
  assert.equal(me.status, 200)

  const vulns = await call('/vulns', { cookie })
  assert.equal(vulns.status, 200)
  const detailed = vulns.json.data.items.find((v) => v.cve === 'CVE-2026-0001')
  assert.ok(detailed)
  assert.equal(detailed.cvss_score, 9.8)
  assert.equal(detailed.cpe[0].vendor, 'apache')
  assert.equal(detailed.poc[0], 'https://github.com/org/repo-exploit')

  const xlsxRes = await fetch(base + '/vulns/export-xlsx', { headers: { Cookie: cookie } })
  assert.equal(xlsxRes.status, 200)
  assert.match(xlsxRes.headers.get('content-type') || '', /spreadsheetml\.sheet/)
  const xlsxBuf = Buffer.from(await xlsxRes.arrayBuffer())
  assert.equal(xlsxBuf.subarray(0, 2).toString(), 'PK')

  // 入库时间范围导出：一条近期 + 一条老记录，按 from/to 过滤
  db.prepare(`INSERT INTO vuln_informations (title, severity, cve, key, create_time)
              VALUES ('老漏洞', '低危', 'CVE-2025-0001', 'CVE-2025-0001_NVD', '2026-01-05 10:00:00+08:00')`).run()
  db.prepare(`UPDATE vuln_informations SET create_time = '2026-12-05 10:00:00+08:00'
              WHERE cve = 'CVE-2026-0001'`).run()
  const rangedText = await fetch(base + '/vulns/export?from=2026-12-01&to=2026-12-31',
    { headers: { Cookie: cookie } }).then((r) => r.text())
  assert.ok(rangedText.includes('CVE-2026-0001'))
  assert.ok(!rangedText.includes('CVE-2025-0001'))
  const oldRange = await fetch(base + '/vulns/export?from=2026-01-01&to=2026-01-31',
    { headers: { Cookie: cookie } }).then((r) => r.text())
  assert.ok(oldRange.includes('CVE-2025-0001'))
  assert.ok(!oldRange.includes('CVE-2026-0001'))

  const attempts = await call('/security/login-attempts', { cookie })
  assert.equal(attempts.status, 200)
  const badBucket = attempts.json.data.items.find((a) => a.username === 'baduser')
  assert.ok(badBucket)
  assert.equal(badBucket.locked, true)

  const unlocked = await call(`/security/login-attempts/${encodeURIComponent(badBucket.bucket)}`, {
    method: 'DELETE', cookie,
  })
  assert.equal(unlocked.status, 200)

  const sessions = await call('/auth/sessions', { cookie })
  assert.equal(sessions.status, 200)
  assert.ok(sessions.json.data.items.some((s) => s.current))
  assert.ok(sessions.json.data.policy.user_max_failures > 0)

  const second = await call('/auth/login', {
    method: 'POST', body: { username: 'admin', password: 'admin123' },
  })
  const secondCookie = second.cookie
  const secondSessions = await call('/auth/sessions', { cookie: secondCookie })
  const secondId = secondSessions.json.data.items.find((s) => s.current).id

  const revoked = await call(`/auth/sessions/${encodeURIComponent(secondId)}`, {
    method: 'DELETE', cookie,
  })
  assert.equal(revoked.status, 200)
  const revokedMe = await call('/auth/me', { cookie: secondCookie })
  assert.equal(revokedMe.status, 401)

  const others = await call('/auth/sessions', { method: 'DELETE', cookie })
  assert.equal(others.status, 200)
  const stillAlive = await call('/auth/me', { cookie })
  assert.equal(stillAlive.status, 200)

  const reports = await call('/reports?days=7', { cookie })
  assert.equal(reports.status, 200)
  assert.equal(reports.json.data.days, 7)
  assert.ok(Array.isArray(reports.json.data.funnel.steps))
  assert.ok(Array.isArray(reports.json.data.sources))

  const auditCsv = await fetch(base + '/audit/export', { headers: { Cookie: cookie } })
  assert.equal(auditCsv.status, 200)
  const auditText = await auditCsv.text()
  assert.ok(auditText.includes('操作人'))

  db.prepare('INSERT INTO web_logs (level, message, created_at) VALUES (?, ?, ?)')
    .run('warn', '导出测试日志 A', '2026-12-05 16:00:00')
  db.prepare('INSERT INTO web_logs (level, message, created_at) VALUES (?, ?, ?)')
    .run('info', '不应导出的日志 B', '2026-12-05 16:00:01')
  const logExport = await fetch(`${base}/logs/export?q=${encodeURIComponent('导出测试')}&level=warn`, {
    headers: { Cookie: cookie },
  })
  assert.equal(logExport.status, 200)
  assert.ok((logExport.headers.get('content-disposition') || '').includes('.json'))
  const exportedLogs = JSON.parse(await logExport.text())
  assert.equal(exportedLogs.length, 1)
  assert.equal(exportedLogs[0].level, 'warn')
  assert.equal(exportedLogs[0].message, '导出测试日志 A')

  const retention = await call('/system/audit-retention', { cookie })
  assert.equal(retention.status, 200)
  assert.ok(retention.json.data.keep_days >= 0)

  const schedule = await call('/system/backup-schedule', { cookie })
  assert.equal(schedule.status, 200)
  assert.ok(['daily', 'interval'].includes(schedule.json.data.mode))
  assert.ok(schedule.json.data.keep > 0)

  const schema = await call('/system/schema', { cookie })
  assert.equal(schema.status, 200)
  assert.equal(schema.json.data.current_version, getSchemaInfo().latest_version)
  assert.equal(schema.json.data.pending, 0)
  assert.ok(schema.json.data.migrations.length >= 2)

  const aiConfig = await call('/ai/config', { cookie })
  assert.equal(aiConfig.status, 200)
  assert.equal(aiConfig.json.data.enabled, false)
  assert.equal(aiConfig.json.data.model, 'qwen2.5:14b')
  const aiPatch = await call('/ai/config', {
    method: 'PATCH',
    body: { enabled: true, base_url: 'http://127.0.0.1:9999/v1', model: 'test-model' },
    cookie,
  })
  assert.equal(aiPatch.status, 200)
  assert.equal(aiPatch.json.data.enabled, true)
  assert.equal(aiPatch.json.data.base_url, 'http://127.0.0.1:9999/v1')
  const aiDocDir = path.join(tmp, 'ai_docs').replace(/\\/g, '/')
  await call('/ai/config', {
    method: 'PATCH', body: { enabled: false, base_url: '', doc_dir: aiDocDir }, cookie,
  })

  db.prepare(`INSERT INTO web_ai_docs
    (vuln_key, title, severity, cve, related, confidence, product, category, reason,
     judgment_source, doc_json, doc_markdown, doc_path, model, status, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
    .run('CVE-2026-0001_NVD', 'Dify 远程代码执行', '严重', 'CVE-2026-0001', 1, 0.93,
      'Dify', 'ai-native', 'Dify 是 LLM 应用平台', 'model',
      JSON.stringify({ name: 'Dify RCE', product: 'Dify', affected_version: '1.2.0', detail: '沙箱缺失', poc: '暂无公开 POC', fix: '升级版本' }),
      '# Dify RCE\n\n## 漏洞名称\n\nDify RCE\n\n## 漏洞复现 POC\n\n暂无公开 POC\n\n## 情报元数据\n\n- 严重度：严重\n- CVE：CVE-2026-0001\n',
      `${aiDocDir}/CVE-2026-0001.md`, 'test-model', 'done', '2026-12-03 12:00:00', '2026-12-03 12:00:00')
  const aiDocs = await call('/ai/docs?q=Dify&related=1', { cookie })
  assert.equal(aiDocs.status, 200)
  assert.equal(aiDocs.json.data.total, 1)
  assert.equal(aiDocs.json.data.items[0].doc.name, 'Dify RCE')
  const aiDetail = await call('/ai/docs/1', { cookie })
  assert.equal(aiDetail.status, 200)
  assert.equal(aiDetail.json.data.product, 'Dify')
  // 按报告生成时间（created_at）筛选
  const aiRangeIn = await call('/ai/docs?from=2026-12-03&to=2026-12-03', { cookie })
  assert.equal(aiRangeIn.json.data.total, 1)
  const aiRangeOut = await call('/ai/docs?from=2026-12-04', { cookie })
  assert.equal(aiRangeOut.json.data.total, 0)
  const aiDownload = await fetch(base + '/ai/docs/1/download', { headers: { Cookie: cookie } })
  assert.equal(aiDownload.status, 200)
  // 单条下载改为 产品名.zip，解压后 产品名/产品名-漏洞名-编号.md
  assert.match(aiDownload.headers.get('content-disposition') || '', /Dify\.zip/)
  const aiZip = Buffer.from(await aiDownload.arrayBuffer())
  assert.equal(aiZip.subarray(0, 4).toString('hex'), '504b0304') // ZIP 魔数
  assert.ok(aiZip.includes(Buffer.from('Dify/Dify-Dify RCE-CVE-2026-0001.md', 'utf8')))
  assert.ok(aiZip.includes(Buffer.from('暂无公开 POC', 'utf8')))
  // 批量导出：勾选优先，否则按筛选条件
  const aiExport = await fetch(base + '/ai/docs/export?related=1', { headers: { Cookie: cookie } })
  assert.equal(aiExport.status, 200)
  const aiExportZip = Buffer.from(await aiExport.arrayBuffer())
  assert.ok(aiExportZip.includes(Buffer.from('漏洞报告/Dify/Dify-Dify RCE-CVE-2026-0001.md', 'utf8')))
  const aiStats = await call('/ai/stats', { cookie })
  assert.equal(aiStats.status, 200)
  assert.equal(aiStats.json.data.related, 1)
  assert.equal(aiStats.json.data.categories['ai-native'], 1)
  assert.equal(aiStats.json.data.pending_review, 1)

  // 审核字段默认待审；操作员可编辑、通过、驳回，审核后编辑锁定。
  assert.equal(aiDocs.json.data.items[0].review_status, 'pending')
  assert.equal(aiDocs.json.data.items[0].sync_status, 'not_synced')

  const edited = await call('/ai/docs/1', {
    method: 'PATCH',
    body: { doc: { ...aiDetail.json.data.doc, product: 'Dify 1.2.0（已核实）' } },
    cookie,
  })
  assert.equal(edited.status, 200)
  assert.equal(edited.json.data.doc.product, 'Dify 1.2.0（已核实）')
  assert.equal(edited.json.data.doc_version, 2)
  assert.ok(edited.json.data.doc_markdown.includes('## 产品信息'))
  assert.ok(edited.json.data.doc_markdown.includes('Dify 1.2.0（已核实）'))
  assert.ok(edited.json.data.doc_markdown.includes('## 情报元数据'))
  assert.equal(edited.json.data.file_sync.ok, true)
  const syncedText = fs.readFileSync(edited.json.data.file_sync.path, 'utf8')
  assert.equal(syncedText, edited.json.data.doc_markdown)

  const approved = await call('/ai/docs/1/review', {
    method: 'POST', body: { action: 'approve', note: '信息已核对' }, cookie,
  })
  assert.equal(approved.status, 200)
  assert.equal(approved.json.data.review_status, 'approved')
  assert.equal(approved.json.data.sync_status, 'pending')
  assert.equal(approved.json.data.reviewer, 'admin')
  assert.equal(approved.json.data.review_note, '信息已核对')

  const lockedEdit = await call('/ai/docs/1', {
    method: 'PATCH', body: { doc: aiDetail.json.data.doc }, cookie,
  })
  assert.equal(lockedEdit.status, 409)

  const pendingList = await call('/ai/docs?review_status=pending', { cookie })
  assert.equal(pendingList.status, 200)
  assert.equal(pendingList.json.data.total, 0)

  const statsAfter = await call('/ai/stats', { cookie })
  assert.equal(statsAfter.json.data.approved, 1)
  assert.equal(statsAfter.json.data.awaiting_sync, 1)

  const batch = await call('/ai/docs/batch-review', {
    method: 'POST', body: { ids: [1], action: 'reject', note: '批量复核' }, cookie,
  })
  assert.equal(batch.status, 200)
  assert.equal(batch.json.data.updated, 1)
  const rejected = await call('/ai/docs/1', { cookie })
  assert.equal(rejected.json.data.review_status, 'rejected')
  assert.equal(rejected.json.data.sync_status, 'not_synced')

  const createdViewer = await call('/users', {
    method: 'POST', body: { username: 'viewer', password: 'viewer123', role: 'viewer' }, cookie,
  })
  assert.equal(createdViewer.status, 200)
  const viewerLogin = await call('/auth/login', {
    method: 'POST', body: { username: 'viewer', password: 'viewer123' },
  })
  assert.equal(viewerLogin.status, 200)
  const denied = await call('/ai/docs/1/review', {
    method: 'POST', body: { action: 'approve' }, cookie: viewerLogin.cookie,
  })
  assert.equal(denied.status, 403)

  const operatorCreated = await call('/users', {
    method: 'POST', body: { username: 'operator', password: 'operator123', role: 'operator' }, cookie,
  })
  assert.equal(operatorCreated.status, 200)
  const operatorLogin = await call('/auth/login', {
    method: 'POST', body: { username: 'operator', password: 'operator123' },
  })
  assert.equal(operatorLogin.status, 200)
  const operatorReview = await call('/ai/docs/1/review', {
    method: 'POST', body: { action: 'approve', note: '操作员复核' }, cookie: operatorLogin.cookie,
  })
  assert.equal(operatorReview.status, 200)
  assert.equal(operatorReview.json.data.reviewer, 'operator')

  const policy = await call('/security/policy', { cookie })
  assert.equal(policy.status, 200)
  assert.equal(policy.json.data.idle_minutes, 30)

  const currentId = sessions.json.data.items.find((s) => s.current)?.id
  assert.ok(currentId)
  db.prepare('UPDATE web_sessions SET last_seen_at = ? WHERE token_hash = ?')
    .run('2020-01-01 00:00:00', currentId)
  const idleMe = await call('/auth/me', { cookie })
  assert.equal(idleMe.status, 401)
})

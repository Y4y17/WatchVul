/**
 * config.yaml 写入格式测试
 * 关键回归：布尔值必须写成裸 true/false，不能带引号，
 * 否则 Go 侧 yaml.Unmarshal 到 bool 字段失败，导致热加载整体回滚。
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'watchvuln-config-'))
const cfgPath = path.join(tmp, 'config.yaml')
process.env.WV_CONFIG = cfgPath

const base = `# 测试配置
db_conn: "sqlite3://vuln_v3.sqlite3"
sources: [ "avd" ]
interval: 30m
enable_cve_filter: true
cve_cvss_min: 7.0
no_github_search: false
no_start_message: false
no_sleep: false
diff_mode: false
skip_tls_verify: false
white_keywords: [ ]
black_keywords: [ ]
ai_filter:
  enabled: true
  base_url: "http://127.0.0.1:9999/v1"
  model: "test-model"
  api_key: "key"
  timeout_sec: 30
  min_confidence: 0.6
  full_scan: false
  include_plugin: true
  generate_doc: true
  doc_dir: "ai_docs"
  keywords: [ ]
pusher:
  - type: webhook
    url: "http://127.0.0.1/test"
`

test('updateConfig 写入裸布尔值，可被 Go yaml 解析', async () => {
  fs.writeFileSync(cfgPath, base, 'utf8')
  const { updateConfig, getConfig } = await import('./config.js')

  const out = updateConfig({ interval: '15m', no_sleep: true, enable_cve_filter: false })
  const text = fs.readFileSync(cfgPath, 'utf8')

  assert.equal(out.interval, '15m')
  assert.equal(out.no_sleep, true)
  assert.equal(out.enable_cve_filter, false)
  // 任何带引号的布尔字面量都不应存在
  assert.doesNotMatch(text, /^\s*(enable_cve_filter|no_github_search|no_start_message|no_sleep|diff_mode|skip_tls_verify|enabled|generate_doc|include_plugin|full_scan):\s*["'](true|false)["']\s*$/m)
  assert.match(text, /^interval: "15m"$/m)
  assert.match(text, /^no_sleep: true$/m)
  assert.match(text, /^enable_cve_filter: false$/m)
  // ai_filter 段布尔同样保持裸值
  assert.match(text, /^  enabled: true$/m)
  assert.match(text, /^  full_scan: false$/m)
})

test('updateConfig 写入裸数值 cve_cvss_min，可被 Go yaml 解析', async () => {
  fs.writeFileSync(cfgPath, base, 'utf8')
  const { updateConfig, getConfig } = await import('./config.js?bust=cvss')

  const out = updateConfig({ cve_cvss_min: 8.5 })
  const text = fs.readFileSync(cfgPath, 'utf8')

  assert.equal(out.cve_cvss_min, 8.5)
  assert.match(text, /^cve_cvss_min: 8\.5$/m)
  assert.doesNotMatch(text, /^cve_cvss_min:\s*["']/m)
})

test('老配置缺少 cve_cvss_min 时展示默认 7，保存后自动补键', async () => {
  const old = base.replace(/^cve_cvss_min: 7\.0\n/m, '')
  fs.writeFileSync(cfgPath, old, 'utf8')
  const { updateConfig, getConfig } = await import('./config.js?bust=cvss-missing')

  assert.equal(getConfig().cve_cvss_min, 7)
  updateConfig({ cve_cvss_min: 7.5 })
  const text = fs.readFileSync(cfgPath, 'utf8')
  assert.match(text, /^cve_cvss_min: 7\.5$/m)
  assert.equal(getConfig().cve_cvss_min, 7.5)
})

test('updateConfig 自愈历史被写成字符串 "true"/"false" 的布尔', async () => {
  const broken = base
    .replace('enable_cve_filter: true', 'enable_cve_filter: "true"')
    .replace('no_sleep: false', 'no_sleep: "false"')
    .replace('  full_scan: false', '  full_scan: "false"')
  fs.writeFileSync(cfgPath, broken, 'utf8')

  const { updateConfig } = await import('./config.js?bust=2')
  updateConfig({ interval: '15m' })
  const text = fs.readFileSync(cfgPath, 'utf8')

  assert.doesNotMatch(text, /^\s*(enable_cve_filter|no_sleep|full_scan):\s*["'](true|false)["']\s*$/m)
  assert.match(text, /^enable_cve_filter: true$/m)
  assert.match(text, /^no_sleep: false$/m)
  assert.match(text, /^  full_scan: false$/m)
})

test('ai_filter.push_only_related 缺键默认 true 且可写回 false', async () => {
  fs.writeFileSync(cfgPath, base, 'utf8')
  const { getConfig, updateConfig } = await import('./config.js?bust=ai-related')
  assert.equal(getConfig().ai_filter.push_only_related, true)

  updateConfig({ ai_filter: { push_only_related: false } })
  assert.match(fs.readFileSync(cfgPath, 'utf8'), /^\s+push_only_related: false$/m)
  assert.equal(getConfig().ai_filter.push_only_related, false)

  updateConfig({ ai_filter: { push_only_related: true } })
  assert.equal(getConfig().ai_filter.push_only_related, true)
})

test('cnvd_cookie 写入、掩码返回与掩码值保留', async () => {
  // base 没有 proxy 行，覆盖「缺键追加」路径
  fs.writeFileSync(cfgPath, base, 'utf8')
  const { updateConfig, getConfig } = await import('./config.js?bust=cnvd')

  // 默认为空，掩码返回空字符串
  assert.equal(getConfig().cnvd_cookie, '')

  // 写入真实 Cookie
  const out = updateConfig({ cnvd_cookie: 'SESSION=abc123; __jsluid_s=xyz' })
  let text = fs.readFileSync(cfgPath, 'utf8')
  assert.match(text, /^cnvd_cookie: "SESSION=abc123; __jsluid_s=xyz"$/m)
  assert.equal(out.cnvd_cookie, 'SESSIO****_s=xyz')

  // 掩码值回传时保留原值
  const masked = getConfig().cnvd_cookie
  assert.ok(masked.includes('****'))
  updateConfig({ cnvd_cookie: masked })
  assert.match(fs.readFileSync(cfgPath, 'utf8'), /^cnvd_cookie: "SESSION=abc123; __jsluid_s=xyz"$/m)

  // reveal 时返回原值
  assert.equal(getConfig({ reveal: true }).cnvd_cookie, 'SESSION=abc123; __jsluid_s=xyz')

  // 清空 Cookie
  updateConfig({ cnvd_cookie: '' })
  assert.match(fs.readFileSync(cfgPath, 'utf8'), /^cnvd_cookie: ""$/m)
})

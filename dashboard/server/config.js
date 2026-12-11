/**
 * WatchVuln Web 控制台 · config.yaml 读写
 * ---------------------------------------------------------------
 * 针对本项目固定格式做行级替换，保留注释与其它配置。
 * 同时提供多推送渠道的解析/生成，以及原始 YAML 的安全保存（备份+校验+回滚）。
 */
import fs from 'node:fs'
import path from 'node:path'
import { CONFIG_PATH } from './db.js'

function read() {
  return fs.readFileSync(CONFIG_PATH, 'utf8')
}

function write(text) {
  fs.writeFileSync(CONFIG_PATH, text, 'utf8')
}

function unquote(s) {
  return String(s || '').trim().replace(/^["']|["']$/g, '')
}

function quote(s) {
  return `"${String(s ?? '').replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`
}

function mask(s) {
  if (!s) return ''
  if (s.length <= 10) return s.slice(0, 2) + '****' + s.slice(-2)
  return s.slice(0, 6) + '****' + s.slice(-6)
}

/* ---------- 推送渠道元数据（与 Go push 包一一对应） ---------- */

export const PUSHER_TYPES = [
  { type: 'dingding', label: '钉钉', fields: [
    { key: 'access_token', label: 'Webhook Access Token', secret: true },
    { key: 'sign_secret', label: '签名密钥 SEC', secret: true },
  ] },
  { type: 'lark', label: '飞书 / Lark', fields: [
    { key: 'access_token', label: 'Webhook Access Token', secret: true },
    { key: 'sign_secret', label: '签名密钥', secret: true },
  ] },
  { type: 'wechatwork', label: '企业微信', fields: [
    { key: 'key', label: '群机器人 Key', secret: true },
  ] },
  { type: 'lanxin', label: '蓝信', fields: [
    { key: 'domain', label: '域名' },
    { key: 'access_token', label: 'Access Token', secret: true },
    { key: 'sign_secret', label: '签名密钥', secret: true },
  ] },
  { type: 'webhook', label: '通用 Webhook', fields: [
    { key: 'url', label: 'Webhook URL', secret: true },
  ] },
  { type: 'bark', label: 'Bark', fields: [
    { key: 'url', label: '推送 URL', secret: true },
  ] },
  { type: 'serverchan', label: 'Server 酱', fields: [
    { key: 'key', label: 'SendKey', secret: true },
  ] },
  { type: 'pushplus', label: 'PushPlus', fields: [
    { key: 'token', label: 'Token', secret: true },
  ] },
  { type: 'wpush', label: 'WPush', fields: [
    { key: 'apikey', label: 'API Key', secret: true },
    { key: 'channel', label: 'Channel' },
    { key: 'topic_code', label: 'Topic Code' },
  ] },
  { type: 'telegram', label: 'Telegram', fields: [
    { key: 'bot_token', label: 'Bot Token', secret: true },
    { key: 'chat_ids', label: 'Chat ID（逗号分隔）' },
  ] },
  { type: 'slack', label: 'Slack', fields: [
    { key: 'webhook_url', label: 'Webhook URL', secret: true },
    { key: 'channel', label: 'Channel' },
  ] },
  { type: 'ct', label: '长亭内部', fields: [
    { key: 'token', label: 'Token', secret: true },
    { key: 'group_chat', label: '群聊 ID' },
  ] },
]

function metaOf(type) {
  return PUSHER_TYPES.find((t) => t.type === type)
}

/* ---------- 通用标量/数组 ---------- */

function getScalar(text, key) {
  const m = text.match(new RegExp(`^\\s*${key}:\\s*(.*)$`, 'm'))
  return m ? unquote(m[1]) : ''
}

function setScalar(text, key, value) {
  const re = new RegExp(`^(\\s*${key}:\\s*)(.*)$`, 'm')
  if (!re.test(text)) {
    // 新键：插在 proxy: 行后保持顶层缩进；没有 proxy: 则追加到文件末尾。
    const anchor = /^(\s*proxy:\s*.*)$/m
    if (anchor.test(text)) return text.replace(anchor, `$1\n${key}: ${quote(value)}`)
    return `${text.replace(/\s*$/, '')}\n${key}: ${quote(value)}\n`
  }
  return text.replace(re, (_, prefix) => `${prefix}${quote(value)}`)
}

function getNumber(text, key) {
  const n = Number.parseFloat(getScalar(text, key))
  return Number.isFinite(n) ? n : 0
}

// 数值必须写成裸数字，不能加引号，否则 Go 侧 yaml.Unmarshal 到 float64 会失败。
function setNumber(text, key, value) {
  const n = Number(value)
  if (!Number.isFinite(n)) return text
  const re = new RegExp(`^(\\s*${key}:\\s*)(.*)$`, 'm')
  if (re.test(text)) return text.replace(re, (_, prefix) => `${prefix}${n}`)
  // 老配置没有该键时，插在 enable_cve_filter 后面，保持顶层缩进一致。
  const anchor = /^(\s*enable_cve_filter:\s*.*)$/m
  if (anchor.test(text)) return text.replace(anchor, `$1\n${key}: ${n}`)
  return text
}

function getArray(text, key) {
  const m = text.match(new RegExp(`^${key}:\\s*\\[(.*?)\\]`, 'm'))
  if (!m) return []
  return m[1].split(',').map(unquote).filter(Boolean)
}

function setArray(text, key, arr) {
  const values = (arr || []).map(quote).join(', ')
  const re = new RegExp(`^${key}:\\s*\\[[^\\]]*\\]`, 'm')
  if (!re.test(text)) return text
  return text.replace(re, `${key}: [ ${values} ]`)
}

function getBool(text, key) {
  return getScalar(text, key) === 'true'
}

function setBool(text, key, value) {
  // 布尔必须写成裸 true/false，不能用 setScalar（它会加引号变成字符串，
  // Go 侧 yaml.Unmarshal 到 bool 字段会失败，导致整个配置热加载回滚）。
  const re = new RegExp(`^(\\s*${key}:\\s*)(.*)$`, 'm')
  if (!re.test(text)) return text
  return text.replace(re, (_, prefix) => `${prefix}${value ? 'true' : 'false'}`)
}

/* ---------- ai_filter 段解析与生成 ---------- */

const AI_BOOL_KEYS = ['enabled', 'push_only_related', 'generate_doc', 'include_plugin', 'full_scan']
const AI_NUM_KEYS = ['timeout_sec', 'min_confidence']
const AI_STR_KEYS = ['base_url', 'model', 'api_key', 'doc_dir']

function parseInlineArray(raw) {
  const m = String(raw || '').match(/\[(.*?)\]/)
  if (!m) return []
  return m[1].split(',').map(unquote).filter(Boolean)
}

function getAIFilter({ reveal = false } = {}) {
  const lines = String(read()).split(/\r?\n/)
  const out = {}
  let inBlock = false
  for (const line of lines) {
    if (/^ai_filter:\s*$/.test(line)) { inBlock = true; continue }
    if (inBlock && /^\S/.test(line)) break
    if (!inBlock) continue
    const m = line.match(/^\s+([a-zA-Z_][a-zA-Z0-9_]*):\s*(.*)$/)
    if (!m) continue
    const [, key, raw] = m
    if (key === 'keywords') out[key] = parseInlineArray(raw)
    else if (AI_BOOL_KEYS.includes(key)) out[key] = unquote(raw) === 'true'
    else if (AI_NUM_KEYS.includes(key)) out[key] = Number(unquote(raw)) || 0
    else out[key] = unquote(raw)
  }
  const result = {
    enabled: out.enabled ?? false,
    push_only_related: out.push_only_related ?? true,
    base_url: out.base_url || '',
    model: out.model || 'qwen2.5:14b',
    api_key: out.api_key || '',
    timeout_sec: out.timeout_sec || 30,
    min_confidence: out.min_confidence ?? 0.6,
    full_scan: out.full_scan ?? false,
    include_plugin: out.include_plugin ?? true,
    generate_doc: out.generate_doc ?? true,
    doc_dir: out.doc_dir || 'ai_docs',
    keywords: out.keywords || [],
  }
  if (!reveal && result.api_key) result.api_key = mask(result.api_key)
  return result
}

function serializeAIFilter(cfg, comments = []) {
  const lines = ['ai_filter:']
  lines.push(`  enabled: ${cfg.enabled ? 'true' : 'false'}`)
  lines.push(`  push_only_related: ${cfg.push_only_related === false ? 'false' : 'true'}`)
  lines.push(`  base_url: ${quote(cfg.base_url || '')}`)
  lines.push(`  model: ${quote(cfg.model || 'qwen2.5:14b')}`)
  lines.push(`  api_key: ${quote(cfg.api_key || '')}`)
  lines.push(`  timeout_sec: ${Number(cfg.timeout_sec) || 30}`)
  lines.push(`  min_confidence: ${Number(cfg.min_confidence) || 0.6}`)
  lines.push(`  full_scan: ${cfg.full_scan ? 'true' : 'false'}`)
  lines.push(`  include_plugin: ${cfg.include_plugin === false ? 'false' : 'true'}`)
  lines.push(`  generate_doc: ${cfg.generate_doc === false ? 'false' : 'true'}`)
  lines.push(`  doc_dir: ${quote(cfg.doc_dir || 'ai_docs')}`)
  lines.push(`  keywords: [ ${(cfg.keywords || []).map(quote).join(', ')} ]`)
  if (comments.length) {
    lines.push('')
    lines.push(...comments)
  }
  lines.push('')
  return lines.join('\n')
}

function setAIFilter(patch) {
  const text = read()
  const old = getAIFilter({ reveal: true })
  const next = { ...old, ...(patch || {}) }
  if (typeof next.api_key === 'string' && next.api_key.includes('****')) next.api_key = old.api_key

  const lines = String(text).split(/\r?\n/)
  const start = lines.findIndex((l) => /^ai_filter:\s*$/.test(l))
  let end = lines.length
  if (start >= 0) {
    for (let i = start + 1; i < lines.length; i++) {
      if (/^\S/.test(lines[i])) { end = i; break }
    }
  }
  const comments = start >= 0
    ? lines.slice(start + 1, end).filter((l) => l.trim().startsWith('#')).map((l) => l.trimEnd())
    : []
  const block = serializeAIFilter(next, comments)
  if (start < 0) {
    write(`${lines.join('\n').replace(/\s*$/, '')}\n\n${block}`)
  } else {
    lines.splice(start, end - start, ...block.split('\n'))
    write(lines.join('\n'))
  }
  return getAIFilter()
}

/* ---------- pusher 段解析与生成 ---------- */

export function parsePushers(text) {
  const lines = String(text).split(/\r?\n/)
  const pushers = []
  let current = null
  let inPusher = false

  for (const line of lines) {
    if (/^pusher:\s*$/.test(line)) { inPusher = true; continue }
    if (!inPusher) continue
    // 顶层新键（非注释）意味着 pusher 段结束
    if (/^\S/.test(line)) break
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#')) continue

    const item = trimmed.match(/^-\s*type:\s*(.*)$/)
    if (item) {
      if (current) pushers.push(current)
      current = { type: unquote(item[1]) }
      continue
    }
    if (current) {
      const kv = line.match(/^\s+([a-zA-Z_][a-zA-Z0-9_]*):\s*(.*)$/)
      if (kv) current[kv[1]] = unquote(kv[2])
    }
  }
  if (current) pushers.push(current)
  return pushers
}

function serializePushers(text, pushers) {
  const lines = String(text).split(/\r?\n/)
  const start = lines.findIndex((l) => /^pusher:\s*$/.test(l))
  let end = lines.length
  if (start >= 0) {
    for (let i = start + 1; i < lines.length; i++) {
      if (/^\S/.test(lines[i])) { end = i; break }
    }
  }

  // 保留原段中的注释行，放在新块末尾
  const comments = start >= 0
    ? lines.slice(start + 1, end).filter((l) => l.trim().startsWith('#')).map((l) => l.trimEnd())
    : []

  const block = ['pusher:']
  for (const p of pushers || []) {
    if (!p.type) continue
    block.push(`  - type: ${quote(p.type)}`)
    const meta = metaOf(p.type)
    const keys = meta ? meta.fields.map((f) => f.key) : Object.keys(p).filter((k) => k !== 'type')
    for (const key of keys) {
      if (p[key] === undefined || p[key] === null || p[key] === '') continue
      block.push(`    ${key}: ${quote(p[key])}`)
    }
  }
  if (comments.length) {
    block.push('')
    block.push(...comments)
  }
  block.push('')

  if (start < 0) return `${lines.join('\n').replace(/\s*$/, '')}\n\n${block.join('\n')}`
  lines.splice(start, end - start, ...block)
  return lines.join('\n')
}

/* ---------- 对外：渠道 ---------- */

export function getPushers({ reveal = false } = {}) {
  return parsePushers(read()).map((p, index) => {
    const meta = metaOf(p.type)
    const out = { ...p, index, label: meta?.label || p.type }
    if (!reveal) {
      for (const f of meta?.fields || []) {
        if (f.secret && out[f.key]) out[f.key] = mask(out[f.key])
      }
    }
    return out
  })
}

export function setPushers(pushers) {
  const old = parsePushers(read())
  const normalized = (pushers || []).map((p, i) => {
    const out = { ...p }
    const meta = metaOf(out.type)
    for (const f of meta?.fields || []) {
      const v = out[f.key]
      if (f.secret && typeof v === 'string' && v.includes('****')) {
        out[f.key] = old[i]?.[f.key] || ''
      }
    }
    return out
  })
  let text = serializePushers(read(), normalized)
  write(text)
  return getPushers()
}

/* ---------- 对外：完整配置 ---------- */

export function getConfig({ reveal = false } = {}) {
  const text = read()
  const pushers = getPushers({ reveal })
  const cveCVSSMin = getNumber(text, 'cve_cvss_min')
  return {
    db_conn: getScalar(text, 'db_conn'),
    sources: getArray(text, 'sources'),
    interval: getScalar(text, 'interval'),
    enable_cve_filter: getBool(text, 'enable_cve_filter'),
    cve_cvss_min: cveCVSSMin > 0 ? cveCVSSMin : 7,
    no_github_search: getBool(text, 'no_github_search'),
    no_start_message: getBool(text, 'no_start_message'),
    no_sleep: getBool(text, 'no_sleep'),
    diff_mode: getBool(text, 'diff_mode'),
    white_keywords: getArray(text, 'white_keywords'),
    black_keywords: getArray(text, 'black_keywords'),
    ai_filter: getAIFilter({ reveal }),
    skip_tls_verify: getBool(text, 'skip_tls_verify'),
    proxy: getScalar(text, 'proxy'),
    // CNVD Cookie：默认掩码返回，reveal 时原样返回
    cnvd_cookie: reveal ? getScalar(text, 'cnvd_cookie') : mask(getScalar(text, 'cnvd_cookie')),
    pushers,
    // 兼容旧版单渠道字段
    pusher: pushers[0] || { type: 'dingding', access_token: '', sign_secret: '' },
  }
}

const BOOL_KEYS = [
  'enable_cve_filter', 'no_github_search', 'no_start_message',
  'no_sleep', 'diff_mode', 'skip_tls_verify',
]
const ARRAY_KEYS = ['sources', 'white_keywords', 'black_keywords']
const SCALAR_KEYS = ['interval', 'proxy', 'cnvd_cookie']
const NUMBER_KEYS = ['cve_cvss_min']

// 修复历史版本把布尔写成带引号字符串的问题（"false" / "true" -> false / true）。
// 只处理已知布尔键，避免误伤字符串值恰好为 "true" 的普通字段。
function normalizeBoolLiterals(text) {
  const keys = [...BOOL_KEYS, ...AI_BOOL_KEYS]
  let out = text
  for (const key of keys) {
    const re = new RegExp(`^(\\s*${key}:\\s*)(["'])(true|false)\\2\\s*$`, 'gim')
    out = out.replace(re, (_, prefix, _q, value) => `${prefix}${value}`)
  }
  return out
}

export function updateConfig(patch) {
  const body = { ...(patch || {}) }
  // 掩码值表示用户未修改，保持原值不变
  if (typeof body.cnvd_cookie === 'string' && body.cnvd_cookie.includes('****')) {
    delete body.cnvd_cookie
  }
  let text = normalizeBoolLiterals(read())
  for (const key of BOOL_KEYS) {
    if (typeof body[key] === 'boolean') text = setBool(text, key, body[key])
  }
  for (const key of ARRAY_KEYS) {
    if (Array.isArray(body[key])) text = setArray(text, key, body[key])
  }
  for (const key of SCALAR_KEYS) {
    if (typeof body[key] === 'string') text = setScalar(text, key, body[key])
  }
  for (const key of NUMBER_KEYS) {
    if (body[key] !== undefined && body[key] !== null && body[key] !== '') {
      text = setNumber(text, key, body[key])
    }
  }
  write(text)
  if (body.ai_filter && typeof body.ai_filter === 'object') setAIFilter(body.ai_filter)
  return getConfig()
}

export { getAIFilter, setAIFilter }

/* ---------- 对外：原始 YAML ---------- */

export function getRawConfig() {
  return { text: read(), path: CONFIG_PATH, backup: `${CONFIG_PATH}.bak` }
}

export function validateConfigText(text) {
  const s = String(text || '')
  if (!s.trim()) return '配置内容不能为空'
  if (s.includes('\t')) return '配置文件不能包含 Tab 字符，请使用空格缩进'
  for (const key of ['sources', 'interval', 'pusher']) {
    if (!new RegExp(`^${key}:`, 'm').test(s)) return `缺少顶层配置项 ${key}:`
  }
  const interval = getScalar(s, 'interval')
  if (!/^\d+[smh]$/.test(interval)) return 'interval 格式应为 30m / 1h 等'
  if (!getArray(s, 'sources').length) return 'sources 不能为空'
  const pushers = parsePushers(s)
  if (!pushers.length) return '至少需要一个 pusher 推送渠道'
  for (const p of pushers) {
    if (!p.type) return '存在未指定 type 的推送渠道'
    if (!metaOf(p.type)) return `不支持的推送类型: ${p.type}`
  }
  return null
}

export function saveRawConfig(text) {
  const backupPath = `${CONFIG_PATH}.bak`
  fs.copyFileSync(CONFIG_PATH, backupPath)
  const error = validateConfigText(text)
  if (error) {
    // 校验失败不覆盖原文件，备份保留供恢复
    return { ok: false, error, backup: path.basename(backupPath) }
  }
  write(String(text))
  return { ok: true, backup: path.basename(backupPath), config: getConfig({ reveal: true }) }
}

export function restoreBackup() {
  const backupPath = `${CONFIG_PATH}.bak`
  if (!fs.existsSync(backupPath)) return { ok: false, error: '没有可用的备份文件' }
  const text = fs.readFileSync(backupPath, 'utf8')
  const error = validateConfigText(text)
  if (error) return { ok: false, error: `备份文件无效：${error}` }
  write(text)
  return { ok: true, text, config: getConfig() }
}

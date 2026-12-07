/**
 * WatchVuln Web 控制台 · 认证与权限
 * 会话：HMAC 签名 token + HttpOnly Cookie + 服务端会话表（可撤销）
 * 登录防护：按「IP+账号」与「IP」双桶计数，窗口内失败超限后锁定。
 */
import crypto from 'node:crypto'
import { db, getSessionSecret, now, verifyPassword, audit } from './db.js'

const COOKIE = 'wv_session'
const MAX_AGE = 8 * 60 * 60 * 1000 // 8 小时

function envInt(name, fallback) {
  const n = Number(process.env[name])
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback
}

function envMinutes(name, fallbackMinutes, allowZero = false) {
  const fallback = fallbackMinutes * 60 * 1000
  if (process.env[name] == null) return fallback
  const n = Number(process.env[name])
  if (!Number.isFinite(n) || n < 0 || (!allowZero && n === 0)) return fallback
  return Math.floor(n * 60 * 1000)
}

const IDLE_MS = envMinutes('WV_SESSION_IDLE_MIN', 30, true)

const WINDOW_MS = envInt('WV_LOGIN_WINDOW_MIN', 15) * 60 * 1000
const USER_MAX_FAIL = envInt('WV_LOGIN_MAX_FAIL', 5)
const USER_LOCK_MS = envInt('WV_LOGIN_LOCK_MIN', 15) * 60 * 1000
const IP_MAX_FAIL = envInt('WV_LOGIN_IP_MAX_FAIL', 20)
const IP_LOCK_MS = envInt('WV_LOGIN_IP_LOCK_MIN', 30) * 60 * 1000

/* 角色 → 权限点 */
export const ROLE_PERMS = {
  admin: ['*'],
  operator: [
    'vuln.read', 'vuln.write',
    'source.read', 'source.write',
    'push.read',
    'settings.read',
    'audit.read',
    'user.read',
  ],
  viewer: [
    'vuln.read', 'source.read', 'push.read',
    'settings.read', 'audit.read', 'user.read',
  ],
}

export const ROLE_LABELS = { admin: '管理员', operator: '操作员', viewer: '只读' }

export function hasPerm(user, perm) {
  if (!user) return false
  const perms = ROLE_PERMS[user.role] || []
  return perms.includes('*') || perms.includes(perm)
}

function sign(data) {
  return crypto.createHmac('sha256', getSessionSecret()).update(data).digest('base64url')
}

function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex')
}

function getToken(req) {
  const raw = req.headers.cookie || ''
  const item = raw.split(';').map((s) => s.trim()).find((s) => s.startsWith(`${COOKIE}=`))
  return item ? item.slice(COOKIE.length + 1) : null
}

export function getSessionHash(req) {
  const token = getToken(req)
  return token ? hashToken(token) : null
}

function formatTime(ms) {
  if (!ms) return ''
  const d = new Date(ms)
  const pad = (n) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

export function currentUser(req) {
  const token = getToken(req)
  if (!token) return null
  const [payload, sig] = token.split('.')
  if (!payload || !sig || sig !== sign(payload)) return null
  let data
  try {
    data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'))
  } catch {
    return null
  }
  if (!data.exp || data.exp < Date.now()) return null

  const hash = hashToken(token)
  const session = db.prepare('SELECT * FROM web_sessions WHERE token_hash = ?').get(hash)
  if (!session || session.expires_at < Date.now()) return null

  // 闲置超时：默认 30 分钟无活动即失效，WV_SESSION_IDLE_MIN=0 可关闭。
  if (IDLE_MS > 0) {
    const lastSeen = Date.parse(session.last_seen_at || session.created_at)
    if (Number.isFinite(lastSeen) && Date.now() - lastSeen > IDLE_MS) {
      db.prepare('DELETE FROM web_sessions WHERE token_hash = ?').run(hash)
      return null
    }
  }

  // 活跃时间最多每 30 秒写一次，避免每次 API 请求都产生写操作。
  db.prepare(`UPDATE web_sessions SET last_seen_at = ?
              WHERE token_hash = ? AND last_seen_at < ?`)
    .run(now(), hash, formatTime(Date.now() - 30 * 1000))

  const user = db.prepare(`SELECT id, username, role, display_name, status, last_login_at
                           FROM web_users WHERE id = ?`).get(session.user_id)
  if (!user || user.status !== 'active') return null
  return user
}

export function login(username, password, ip = '') {
  const user = db.prepare('SELECT * FROM web_users WHERE username = ?').get(String(username || ''))
  if (!user || user.status !== 'active' || !verifyPassword(password, user.password_hash)) return null
  db.prepare('UPDATE web_users SET last_login_at = ? WHERE id = ?').run(now(), user.id)
  audit(user, 'login', 'auth', '登录成功', ip)
  return {
    id: user.id,
    username: user.username,
    role: user.role,
    display_name: user.display_name,
    last_login_at: user.last_login_at,
  }
}

export function setSession(res, user, meta = {}) {
  const payload = Buffer.from(JSON.stringify({
    uid: user.id,
    exp: Date.now() + MAX_AGE,
    nonce: crypto.randomBytes(8).toString('hex'),
  })).toString('base64url')
  const token = `${payload}.${sign(payload)}`
  const createdAt = now()
  db.prepare(`INSERT INTO web_sessions
              (token_hash, user_id, expires_at, created_at, ip, user_agent, last_seen_at)
              VALUES (?, ?, ?, ?, ?, ?, ?)`)
    .run(
      hashToken(token), user.id, Date.now() + MAX_AGE, createdAt,
      String(meta.ip || ''), String(meta.userAgent || '').slice(0, 300), createdAt,
    )
  res.setHeader('Set-Cookie', `${COOKIE}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${Math.floor(MAX_AGE / 1000)}`)
}

export function clearSession(req, res, user) {
  const token = getToken(req)
  if (token) db.prepare('DELETE FROM web_sessions WHERE token_hash = ?').run(hashToken(token))
  res.setHeader('Set-Cookie', `${COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`)
  if (user) audit(user, 'logout', 'auth', '退出登录')
}

/* ---------- 登录限速 ---------- */

export function getLoginPolicy() {
  return {
    window_minutes: WINDOW_MS / 60000,
    user_max_failures: USER_MAX_FAIL,
    user_lock_minutes: USER_LOCK_MS / 60000,
    ip_max_failures: IP_MAX_FAIL,
    ip_lock_minutes: IP_LOCK_MS / 60000,
  }
}

export function getSessionPolicy() {
  return {
    idle_minutes: IDLE_MS / 60000,
    absolute_hours: MAX_AGE / (60 * 60 * 1000),
    activity_write_seconds: 30,
  }
}

function bucketFor(kind, ip, username) {
  const safeIp = String(ip || 'unknown').slice(0, 100)
  return kind === 'user'
    ? `u:${safeIp}:${String(username || '').toLowerCase().slice(0, 64)}`
    : `ip:${safeIp}`
}

function resetBucket(row, ts) {
  if ((row.locked_until && row.locked_until <= ts) || row.last_failed_at < ts - WINDOW_MS) {
    db.prepare(`UPDATE web_login_attempts
                SET failures = 0, locked_until = 0, first_failed_at = 0
                WHERE bucket = ?`).run(row.bucket)
    row.failures = 0
    row.locked_until = 0
    row.first_failed_at = 0
  }
}

export function checkLoginGuard(username, ip) {
  const ts = Date.now()
  for (const kind of ['user', 'ip']) {
    const row = db.prepare('SELECT * FROM web_login_attempts WHERE bucket = ?').get(bucketFor(kind, ip, username))
    if (!row) continue
    if (row.locked_until > ts) {
      return {
        blocked: true,
        kind,
        retry_after: Math.ceil((row.locked_until - ts) / 1000),
      }
    }
    resetBucket(row, ts)
  }
  return { blocked: false }
}

export function noteLoginFailure(username, ip) {
  const ts = Date.now()
  let remaining = USER_MAX_FAIL
  for (const kind of ['user', 'ip']) {
    const bucket = bucketFor(kind, ip, username)
    const limit = kind === 'user' ? USER_MAX_FAIL : IP_MAX_FAIL
    const lockMs = kind === 'user' ? USER_LOCK_MS : IP_LOCK_MS
    let row = db.prepare('SELECT * FROM web_login_attempts WHERE bucket = ?').get(bucket)
    if (!row) {
      db.prepare(`INSERT INTO web_login_attempts
                  (bucket, kind, ip, username, failures, first_failed_at, last_failed_at, locked_until)
                  VALUES (?, ?, ?, ?, 0, 0, 0, 0)`)
        .run(bucket, kind, String(ip || ''), String(username || '').slice(0, 64))
      row = db.prepare('SELECT * FROM web_login_attempts WHERE bucket = ?').get(bucket)
    }
    resetBucket(row, ts)
    const failures = row.failures + 1
    const lockedUntil = failures >= limit ? ts + lockMs : 0
    db.prepare(`UPDATE web_login_attempts
                SET failures = ?, first_failed_at = CASE WHEN first_failed_at = 0 THEN ? ELSE first_failed_at END,
                    last_failed_at = ?, locked_until = ?
                WHERE bucket = ?`)
      .run(failures, ts, ts, lockedUntil, bucket)
    if (kind === 'user') remaining = Math.max(0, limit - failures)
    if (lockedUntil) {
      audit({ username: String(username || 'unknown') }, 'auth.login_locked', 'auth',
        `${kind === 'user' ? '账号' : 'IP'} 失败达到 ${limit} 次，锁定 ${lockMs / 60000} 分钟`, ip)
    }
  }
  audit({ username: String(username || 'unknown') }, 'auth.login_failed', 'auth', '登录失败', ip)
  return { remaining }
}

export function clearLoginFailures(username, ip) {
  db.prepare('DELETE FROM web_login_attempts WHERE bucket IN (?, ?)')
    .run(bucketFor('user', ip, username), bucketFor('ip', ip, username))
}

export function listLoginAttempts() {
  const ts = Date.now()
  const rows = db.prepare(`SELECT * FROM web_login_attempts
                           WHERE locked_until > ? OR failures > 0
                           ORDER BY locked_until DESC, last_failed_at DESC`).all(ts)
  return rows.map((r) => ({
    bucket: r.bucket,
    kind: r.kind,
    ip: r.ip,
    username: r.username,
    failures: r.failures,
    locked: r.locked_until > ts,
    retry_after: r.locked_until > ts ? Math.ceil((r.locked_until - ts) / 1000) : 0,
    first_failed_at: formatTime(r.first_failed_at),
    last_failed_at: formatTime(r.last_failed_at),
    locked_until: formatTime(r.locked_until),
  }))
}

export function unlockLoginAttempt(bucket, actor) {
  const result = db.prepare('DELETE FROM web_login_attempts WHERE bucket = ?').run(String(bucket || ''))
  audit(actor, 'auth.login_unlock', 'auth', `解除登录限制：${bucket}`)
  return result.changes > 0
}

/* ---------- 会话管理 ---------- */

export function listSessions(actor, { all = false, currentHash = null } = {}) {
  const rows = db.prepare(`SELECT s.token_hash, s.user_id, s.ip, s.user_agent,
                                  s.created_at, s.last_seen_at, s.expires_at,
                                  u.username, u.display_name, u.role
                           FROM web_sessions s
                           JOIN web_users u ON u.id = s.user_id
                           WHERE (? = 1 OR s.user_id = ?)
                           ORDER BY s.expires_at DESC, s.created_at DESC`)
    .all(all ? 1 : 0, actor.id)
  const ts = Date.now()
  return rows.map((r) => ({
    id: r.token_hash,
    user_id: r.user_id,
    username: r.username,
    display_name: r.display_name,
    role: r.role,
    role_label: ROLE_LABELS[r.role] || r.role,
    ip: r.ip || '—',
    user_agent: r.user_agent || '—',
    created_at: r.created_at,
    last_seen_at: r.last_seen_at || r.created_at,
    expires_at: formatTime(r.expires_at),
    expired: r.expires_at < ts,
    current: r.token_hash === currentHash,
  }))
}

export function revokeSession(id, actor, currentHash = null) {
  const target = db.prepare('SELECT user_id FROM web_sessions WHERE token_hash = ?').get(String(id || ''))
  if (!target) return { ok: false, reason: 'not_found' }
  if (actor.role !== 'admin' && target.user_id !== actor.id) return { ok: false, reason: 'forbidden' }
  db.prepare('DELETE FROM web_sessions WHERE token_hash = ?').run(id)
  audit(actor, 'session.revoke', 'auth', `吊销会话 ${String(id).slice(0, 12)}…${id === currentHash ? '（当前会话）' : ''}`)
  return { ok: true }
}

export function revokeOtherSessions(actor, currentHash = null) {
  const result = currentHash
    ? db.prepare('DELETE FROM web_sessions WHERE user_id = ? AND token_hash != ?').run(actor.id, currentHash)
    : db.prepare('DELETE FROM web_sessions WHERE user_id = ?').run(actor.id)
  audit(actor, 'session.revoke-others', 'auth', `吊销其它 ${result.changes} 个会话`)
  return { revoked: result.changes }
}

/** 清理已过期会话与陈旧登录计数 */
export function pruneSessions() {
  const ts = Date.now()
  db.prepare('DELETE FROM web_sessions WHERE expires_at < ?').run(ts)
  db.prepare('DELETE FROM web_login_attempts WHERE locked_until < ? AND last_failed_at < ?')
    .run(ts - WINDOW_MS, ts - WINDOW_MS)
}

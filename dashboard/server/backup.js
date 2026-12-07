/**
 * SQLite 备份与恢复
 * ---------------------------------------------------------------
 * 备份使用 VACUUM INTO 生成一致性快照，不锁死在线库。
 * 恢复通过 ATTACH + 表级复制完成，不需要关闭数据库连接，也不依赖文件替换。
 */
import path from 'node:path'
import fs from 'node:fs'
import { db, DB_PATH, ROOT, now, audit } from './db.js'

export const BACKUP_DIR = path.join(ROOT, 'backups')

if (!fs.existsSync(BACKUP_DIR)) fs.mkdirSync(BACKUP_DIR, { recursive: true })

const NAME_RE = /^[A-Za-z0-9._-]+\.sqlite3$/
const META_RE = /^[A-Za-z0-9._-]+\.json$/

function stamp() {
  const d = new Date()
  const p = (n) => String(n).padStart(2, '0')
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`
}

function sqlQuote(value) {
  return `'${String(value).replace(/'/g, "''")}'`
}

function safeName(name) {
  return typeof name === 'string' && NAME_RE.test(name) && !name.includes('..') ? name : null
}

function metaOf(name) {
  const metaPath = path.join(BACKUP_DIR, `${name}.json`)
  let meta = {}
  try { meta = JSON.parse(fs.readFileSync(metaPath, 'utf8')) } catch { /* 无元数据文件也能恢复 */ }
  return meta
}

export function listBackups() {
  const items = fs.readdirSync(BACKUP_DIR)
    .filter((f) => NAME_RE.test(f))
    .map((name) => {
      const stat = fs.statSync(path.join(BACKUP_DIR, name))
      const meta = metaOf(name)
      return {
        name,
        size: stat.size,
        created_at: meta.created_at || stat.mtime.toISOString().slice(0, 19).replace('T', ' '),
        created_by: meta.created_by || '',
        note: meta.note || '',
        auto: !!meta.auto,
      }
    })
    .sort((a, b) => b.name.localeCompare(a.name))
  return {
    items,
    current: {
      path: DB_PATH,
      size: fs.statSync(DB_PATH).size,
      backups: items.length,
    },
  }
}

/** 创建一致性快照。prefix 区分手动、自动备份。 */
export function createBackup(user, note = '', prefix = 'vuln') {
  const name = `${prefix}-${stamp()}.sqlite3`
  const target = path.join(BACKUP_DIR, name)
  if (fs.existsSync(target)) throw new Error('同名备份已存在，请稍后重试')
  db.exec(`VACUUM INTO ${sqlQuote(target)}`)
  const meta = {
    name,
    note: String(note || '').slice(0, 200),
    created_by: user?.username || 'system',
    created_at: now(),
    auto: prefix !== 'vuln',
  }
  fs.writeFileSync(path.join(BACKUP_DIR, `${name}.json`), JSON.stringify(meta, null, 2))
  if (user) audit(user, 'backup.create', name, meta.note || '创建数据库备份')
  return meta
}

/* ---------- 定时备份 ---------- */

let backupTimer = null
let nextRunAt = null

function envEnabled(name, fallback) {
  const raw = process.env[name]
  if (raw == null) return fallback
  return !['0', 'false', 'no', 'off'].includes(String(raw).toLowerCase())
}

export function getBackupSchedule() {
  const intervalMin = Number(process.env.WV_BACKUP_INTERVAL_MIN || 0)
  const rawTime = process.env.WV_BACKUP_TIME || '03:00'
  const match = String(rawTime).match(/^(\d{1,2}):(\d{2})$/)
  const hh = match ? Math.min(23, Number(match[1])) : 3
  const mm = match ? Math.min(59, Number(match[2])) : 0
  return {
    enabled: envEnabled('WV_BACKUP_ENABLED', true),
    mode: Number.isFinite(intervalMin) && intervalMin > 0 ? 'interval' : 'daily',
    time: `${String(hh).padStart(2, '0')}:${String(mm).padStart(2, '0')}`,
    interval_minutes: Number.isFinite(intervalMin) && intervalMin > 0 ? Math.floor(intervalMin) : 0,
    keep: Math.max(1, Number(process.env.WV_BACKUP_KEEP || 7) || 7),
    next_run_at: nextRunAt ? formatLocal(nextRunAt) : '',
  }
}

function formatLocal(ms) {
  const d = new Date(ms)
  const p = (n) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`
}

function nextDelay(schedule) {
  if (schedule.mode === 'interval') return schedule.interval_minutes * 60 * 1000
  const now = new Date()
  const target = new Date(now)
  target.setHours(schedule.mode === 'daily' ? Number(schedule.time.slice(0, 2)) : 3,
    Number(schedule.time.slice(3, 5)), 0, 0)
  if (target <= now) target.setDate(target.getDate() + 1)
  return target.getTime() - now.getTime()
}

function pruneAutoBackups(keep) {
  const auto = listBackups().items
    .filter((b) => b.name.startsWith('auto-'))
    .sort((a, b) => b.name.localeCompare(a.name))
  for (const item of auto.slice(keep)) deleteBackup(item.name, null)
  return auto.length - Math.min(auto.length, keep)
}

function runScheduledBackup() {
  const schedule = getBackupSchedule()
  try {
    const meta = createBackup(null, schedule.mode === 'interval'
      ? `每 ${schedule.interval_minutes} 分钟自动备份`
      : '每日自动备份', 'auto')
    const removed = pruneAutoBackups(schedule.keep)
    console.log(`[backup] 自动备份完成: ${meta.name}，清理旧备份 ${removed} 个`)
  } catch (err) {
    console.error(`[backup] 自动备份失败: ${err.message}`)
  }
  scheduleNext()
}

function scheduleNext() {
  if (backupTimer) clearTimeout(backupTimer)
  const schedule = getBackupSchedule()
  if (!schedule.enabled) {
    nextRunAt = null
    backupTimer = null
    return
  }
  const delay = nextDelay(schedule)
  nextRunAt = Date.now() + delay
  backupTimer = setTimeout(runScheduledBackup, delay)
  backupTimer.unref()
}

export function startBackupScheduler() {
  scheduleNext()
  return getBackupSchedule()
}

export function stopBackupScheduler() {
  if (backupTimer) clearTimeout(backupTimer)
  backupTimer = null
  nextRunAt = null
}

export function runBackupNow() {
  runScheduledBackup()
  return getBackupSchedule()
}

export function backupPath(name) {
  const safe = safeName(name)
  return safe ? path.join(BACKUP_DIR, safe) : null
}

export function deleteBackup(name, user) {
  const file = backupPath(name)
  if (!file || !fs.existsSync(file)) throw new Error('备份不存在')
  fs.unlinkSync(file)
  const metaPath = path.join(BACKUP_DIR, `${name}.json`)
  if (fs.existsSync(metaPath)) fs.unlinkSync(metaPath)
  if (user) audit(user, 'backup.delete', name, '删除数据库备份')
}

/**
 * 从备份恢复。先自动生成一份恢复前快照，再事务化覆盖所有表。
 * 采用 ATTACH 表级复制，避免 Windows 下替换被占用的数据库文件。
 */
export function restoreBackup(name, user) {
  const file = backupPath(name)
  if (!file || !fs.existsSync(file)) throw new Error('备份不存在')
  const safety = createBackup(user, `恢复 ${name} 前的自动备份`, 'safety')

  const alias = `restore_src_${Date.now()}`
  db.exec(`ATTACH DATABASE ${sqlQuote(file)} AS ${alias}`)
  try {
    const check = db.prepare(`SELECT count(*) n FROM ${alias}.sqlite_master`).get()
    if (!check.n) throw new Error('备份文件不是有效的 SQLite 数据库')

    const tables = db.prepare(`SELECT name FROM ${alias}.sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
      .all().map((r) => r.name)
    if (!tables.includes('vuln_informations')) throw new Error('备份中缺少 vuln_informations 表，拒绝恢复')

    db.exec('PRAGMA foreign_keys = OFF')
    db.exec('BEGIN IMMEDIATE')
    try {
      for (const table of tables) {
        const exists = db.prepare(`SELECT 1 FROM main.sqlite_master WHERE type='table' AND name=?`).get(table)
        if (!exists) continue
        db.exec(`DELETE FROM main."${table}"`)
        db.exec(`INSERT INTO main."${table}" SELECT * FROM ${alias}."${table}"`)
        const hasId = db.prepare(`SELECT 1 FROM pragma_table_info(?) WHERE name='id' AND pk=1`).get(table)
        if (hasId && tables.length) {
          db.exec(`UPDATE main.sqlite_sequence SET seq = COALESCE((SELECT max(id) FROM main."${table}"), 0)
                   WHERE name = ${sqlQuote(table)}`)
        }
      }
      db.exec('COMMIT')
    } catch (e) {
      db.exec('ROLLBACK')
      throw e
    } finally {
      db.exec('PRAGMA foreign_keys = ON')
    }
    audit(user, 'backup.restore', name, `从备份恢复，恢复前快照 ${safety.name}`)
    return { safety }
  } finally {
    db.exec(`DETACH DATABASE ${alias}`)
  }
}

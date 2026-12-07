/**
 * WatchVuln Web 控制台 · 数据层
 * ---------------------------------------------------------------
 * 直接读写项目根目录的 vuln_v3.sqlite3。
 * 保留 Go 采集器写入的 vuln_informations 表，另建 Web 系统自身的表。
 */
import { DatabaseSync } from 'node:sqlite'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import fs from 'node:fs'
import crypto from 'node:crypto'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
export const ROOT = path.resolve(__dirname, '..', '..')
export const DB_PATH = process.env.VULN_DB || path.join(ROOT, 'vuln_v3.sqlite3')
export const CONFIG_PATH = process.env.WV_CONFIG || path.join(ROOT, 'config.yaml')

if (!fs.existsSync(DB_PATH)) {
  console.error(`[db] 数据库不存在: ${DB_PATH}`)
  process.exit(1)
}

export const db = new DatabaseSync(DB_PATH)
db.exec('PRAGMA busy_timeout = 8000')

/* ---------- Schema 版本化迁移 ---------- */

function ensureColumn(table, name, ddl) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all().map((r) => r.name)
  if (!cols.includes(name)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${name} ${ddl}`)
}

const MIGRATIONS = [
  {
    version: 1,
    name: 'baseline-web-schema',
    up() {
      db.exec(`
      CREATE TABLE IF NOT EXISTS web_users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'viewer',
        display_name TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'active',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        last_login_at TEXT
      );
      CREATE TABLE IF NOT EXISTS web_sessions (
        token_hash TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_web_sessions_user ON web_sessions(user_id);
      CREATE TABLE IF NOT EXISTS web_audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        username TEXT NOT NULL DEFAULT '',
        action TEXT NOT NULL,
        target TEXT NOT NULL DEFAULT '',
        detail TEXT NOT NULL DEFAULT '',
        ip TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_web_audit_created ON web_audit_logs(created_at);
      CREATE TABLE IF NOT EXISTS web_vuln_meta (
        vuln_id INTEGER PRIMARY KEY,
        status TEXT NOT NULL DEFAULT 'pending',
        assignee TEXT NOT NULL DEFAULT '',
        note TEXT NOT NULL DEFAULT '',
        priority TEXT NOT NULL DEFAULT 'normal',
        due_at TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL DEFAULT ''
      );
      CREATE TABLE IF NOT EXISTS web_vuln_worklog (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        vuln_id INTEGER NOT NULL,
        action TEXT NOT NULL,
        field TEXT NOT NULL DEFAULT '',
        from_value TEXT NOT NULL DEFAULT '',
        to_value TEXT NOT NULL DEFAULT '',
        comment TEXT NOT NULL DEFAULT '',
        username TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_web_worklog_vuln ON web_vuln_worklog(vuln_id, id);
      CREATE TABLE IF NOT EXISTS web_collect_runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        trigger TEXT NOT NULL DEFAULT 'schedule',
        command_id INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'running',
        started_at TEXT NOT NULL,
        finished_at TEXT,
        duration_ms INTEGER NOT NULL DEFAULT 0,
        found INTEGER NOT NULL DEFAULT 0,
        pushed INTEGER NOT NULL DEFAULT 0,
        skipped_filtered INTEGER NOT NULL DEFAULT 0,
        skipped_duplicate INTEGER NOT NULL DEFAULT 0,
        skipped_pushed INTEGER NOT NULL DEFAULT 0,
        push_failed INTEGER NOT NULL DEFAULT 0,
        vuln_count INTEGER NOT NULL DEFAULT 0,
        sources TEXT NOT NULL DEFAULT '{}',
        error TEXT NOT NULL DEFAULT ''
      );
      CREATE INDEX IF NOT EXISTS idx_web_collect_runs_started ON web_collect_runs(started_at);
      CREATE TABLE IF NOT EXISTS web_sources (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        label TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        last_run_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS web_settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      /* 以下表由 Go 采集器写入，Web 端主要负责读取 */
      CREATE TABLE IF NOT EXISTS web_collector_status (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        pid INTEGER NOT NULL DEFAULT 0,
        version TEXT NOT NULL DEFAULT '',
        started_at TEXT NOT NULL DEFAULT '',
        heartbeat_at TEXT NOT NULL DEFAULT '',
        last_run_at TEXT,
        next_run_at TEXT,
        state TEXT NOT NULL DEFAULT 'idle',
        last_error TEXT NOT NULL DEFAULT '',
        interval TEXT NOT NULL DEFAULT '',
        source_count INTEGER NOT NULL DEFAULT 0,
        vuln_count INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS web_push_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        vuln_key TEXT NOT NULL DEFAULT '',
        title TEXT NOT NULL DEFAULT '',
        severity TEXT NOT NULL DEFAULT '',
        channel TEXT NOT NULL,
        kind TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL,
        error TEXT NOT NULL DEFAULT '',
        duration_ms INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_web_push_logs_created ON web_push_logs(created_at);
      CREATE TABLE IF NOT EXISTS web_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        level TEXT NOT NULL DEFAULT 'info',
        message TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_web_logs_created ON web_logs(created_at);
      CREATE TABLE IF NOT EXISTS web_commands (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        type TEXT NOT NULL,
        payload TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'pending',
        result TEXT NOT NULL DEFAULT '',
        error TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        finished_at TEXT
      );
      `)
      ensureColumn('web_vuln_meta', 'priority', "TEXT NOT NULL DEFAULT 'normal'")
      ensureColumn('web_vuln_meta', 'due_at', "TEXT NOT NULL DEFAULT ''")
    },
  },
  {
    version: 2,
    name: 'session-login-throttle',
    up() {
      ensureColumn('web_sessions', 'ip', "TEXT NOT NULL DEFAULT ''")
      ensureColumn('web_sessions', 'user_agent', "TEXT NOT NULL DEFAULT ''")
      ensureColumn('web_sessions', 'last_seen_at', "TEXT NOT NULL DEFAULT ''")
      db.exec(`
      CREATE TABLE IF NOT EXISTS web_login_attempts (
        bucket TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        ip TEXT NOT NULL DEFAULT '',
        username TEXT NOT NULL DEFAULT '',
        failures INTEGER NOT NULL DEFAULT 0,
        first_failed_at INTEGER NOT NULL DEFAULT 0,
        last_failed_at INTEGER NOT NULL DEFAULT 0,
        locked_until INTEGER NOT NULL DEFAULT 0
      );
      CREATE INDEX IF NOT EXISTS idx_web_login_attempts_updated ON web_login_attempts(last_failed_at);
      `)
    },
  },
  {
    version: 3,
    name: 'vuln-detail-fields',
    up() {
      const exists = db.prepare(`SELECT 1 FROM sqlite_master WHERE type='table' AND name='vuln_informations'`).get()
      if (!exists) return
      ensureColumn('vuln_informations', 'cvss_score', 'REAL NOT NULL DEFAULT 0')
      ensureColumn('vuln_informations', 'cvss_vector', "TEXT NOT NULL DEFAULT ''")
      ensureColumn('vuln_informations', 'cpe', "TEXT NOT NULL DEFAULT ''")
      ensureColumn('vuln_informations', 'poc', "TEXT NOT NULL DEFAULT ''")
    },
  },
  {
    version: 4,
    name: 'ai-intel-docs',
    up() {
      db.exec(`
      CREATE TABLE IF NOT EXISTS web_ai_docs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        vuln_key TEXT NOT NULL UNIQUE,
        title TEXT NOT NULL DEFAULT '',
        severity TEXT NOT NULL DEFAULT '',
        cve TEXT NOT NULL DEFAULT '',
        related INTEGER NOT NULL DEFAULT 0,
        confidence REAL NOT NULL DEFAULT 0,
        product TEXT NOT NULL DEFAULT '',
        category TEXT NOT NULL DEFAULT '',
        reason TEXT NOT NULL DEFAULT '',
        judgment_source TEXT NOT NULL DEFAULT '',
        doc_json TEXT NOT NULL DEFAULT '',
        doc_markdown TEXT NOT NULL DEFAULT '',
        doc_path TEXT NOT NULL DEFAULT '',
        model TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'done',
        error TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_web_ai_docs_created ON web_ai_docs(created_at);
      CREATE INDEX IF NOT EXISTS idx_web_ai_docs_related ON web_ai_docs(related);
      `)
    },
  },
  {
    version: 5,
    name: 'ai-doc-review',
    up() {
      ensureColumn('web_ai_docs', 'review_status', "TEXT NOT NULL DEFAULT 'pending'")
      ensureColumn('web_ai_docs', 'reviewer', "TEXT NOT NULL DEFAULT ''")
      ensureColumn('web_ai_docs', 'review_note', "TEXT NOT NULL DEFAULT ''")
      ensureColumn('web_ai_docs', 'reviewed_at', "TEXT NOT NULL DEFAULT ''")
      ensureColumn('web_ai_docs', 'sync_status', "TEXT NOT NULL DEFAULT 'not_synced'")
      ensureColumn('web_ai_docs', 'doc_version', 'INTEGER NOT NULL DEFAULT 1')
      db.exec(`
      CREATE INDEX IF NOT EXISTS idx_web_ai_docs_review ON web_ai_docs(review_status);
      CREATE INDEX IF NOT EXISTS idx_web_ai_docs_sync ON web_ai_docs(sync_status);
      `)
    },
  },
]

function runMigrations() {
  db.exec(`
  CREATE TABLE IF NOT EXISTS web_schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
  );
  `)
  const applied = new Set(db.prepare('SELECT version FROM web_schema_migrations').all().map((r) => r.version))
  for (const migration of MIGRATIONS) {
    if (applied.has(migration.version)) continue
    db.exec('BEGIN IMMEDIATE')
    try {
      migration.up()
      db.prepare(`INSERT INTO web_schema_migrations (version, name, applied_at, detail)
                  VALUES (?, ?, ?, ?)`)
        .run(migration.version, migration.name, now(), `schema v${migration.version}`)
      db.exec('COMMIT')
    } catch (err) {
      db.exec('ROLLBACK')
      throw new Error(`Schema 迁移 v${migration.version} (${migration.name}) 失败: ${err.message}`)
    }
  }
}

runMigrations()

export function getSchemaInfo() {
  const rows = db.prepare('SELECT version, name, applied_at, detail FROM web_schema_migrations ORDER BY version').all()
  const current = rows.length ? Math.max(...rows.map((r) => r.version)) : 0
  const latest = MIGRATIONS.length ? MIGRATIONS[MIGRATIONS.length - 1].version : 0
  return {
    current_version: current,
    latest_version: latest,
    pending: latest - current,
    migrations: rows,
    available: MIGRATIONS.map((m) => ({ version: m.version, name: m.name })),
    web_tables: db.prepare("SELECT count(*) n FROM sqlite_master WHERE type='table' AND name LIKE 'web%'").get().n,
  }
}

/* ---------- 通用工具 ---------- */

export function now() {
  const d = new Date()
  const pad = (n) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

export function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(String(password), salt, 64).toString('hex')
  return `${salt}:${hash}`
}

export function verifyPassword(password, stored) {
  try {
    const [salt, hash] = String(stored).split(':')
    const actual = crypto.scryptSync(String(password), salt, 64).toString('hex')
    return crypto.timingSafeEqual(Buffer.from(actual, 'hex'), Buffer.from(hash, 'hex'))
  } catch {
    return false
  }
}

export function parseJSON(value, fallback = []) {
  if (value == null) return fallback
  if (Array.isArray(value)) return value
  try {
    const s = typeof value === 'string' ? value : Buffer.from(value).toString('utf8')
    return JSON.parse(s)
  } catch {
    return fallback
  }
}

// Go 的 create_time 带单调时钟尾巴：2026-12-02 16:06:54.2867011 +0800 CST m=+0.31
export function cleanTime(v) {
  if (!v) return null
  const m = String(v).match(/^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})/)
  return m ? m[1] : null
}

export function sourceOf(key, from) {
  if (!key) return 'unknown'
  if (key.startsWith('CNVD-')) return 'CNVD'
  if (key.endsWith('_NVD')) return 'NVD'
  if (key.endsWith('_venustech')) return '启明星辰'
  if (key.endsWith('_kev')) return 'CISA KEV'
  if (key.startsWith('CT-')) return '长亭'
  if (key.startsWith('XVE-')) return '微步'
  if (key.startsWith('AVD-')) return '阿里云AVD'
  if (key.startsWith('QVD-')) return '奇安信'
  if (key.startsWith('SSV-')) return 'Seebug'
  if (from && /struts/i.test(from)) return 'Struts2'
  return '其它'
}

export function rowToVuln(r) {
  const meta = r.meta_status != null ? {
    status: r.meta_status || 'pending',
    assignee: r.meta_assignee || '',
    note: r.meta_note || '',
    priority: r.meta_priority || 'normal',
    due_at: r.meta_due_at || '',
    updated_at: r.meta_updated_at || null,
    updated_by: r.meta_updated_by || '',
  } : {
    status: 'pending', assignee: '', note: '', priority: 'normal', due_at: '',
    updated_at: null, updated_by: '',
  }
  return {
    id: r.id,
    key: r.key,
    title: r.title || '',
    description: r.description || '',
    severity: r.severity || '',
    cve: r.cve || null,
    disclosure: r.disclosure || null,
    solutions: r.solutions || '',
    references: parseJSON(r.references),
    tags: parseJSON(r.tags),
    github_search: parseJSON(r.github_search),
    cvss_score: Number(r.cvss_score) || 0,
    cvss_vector: r.cvss_vector || '',
    cpe: parseJSON(r.cpe),
    poc: parseJSON(r.poc),
    from: r.from_url || null,
    source: sourceOf(r.key, r.from_url),
    pushed: !!r.pushed,
    create_time: cleanTime(r.create_time),
    update_time: cleanTime(r.update_time),
    meta,
  }
}

/* ---------- 审计 ---------- */

export function audit(user, action, target = '', detail = '', ip = '') {
  db.prepare(`INSERT INTO web_audit_logs (user_id, username, action, target, detail, ip, created_at)
              VALUES (?, ?, ?, ?, ?, ?, ?)`)
    .run(user?.id || null, user?.username || 'system', action, target, detail, ip, now())
}

export function getAuditRetention() {
  const raw = process.env.WV_AUDIT_KEEP_DAYS
  const keepDays = raw == null ? 180 : Math.max(0, Number(raw) || 0)
  const stats = db.prepare(`SELECT count(*) n, min(created_at) oldest FROM web_audit_logs`).get()
  return { keep_days: keepDays, count: stats.n, oldest: stats.oldest || null }
}

/** 删除超过保留天数的审计日志；keep_days <= 0 表示永久保留。 */
export function pruneAuditLogs(keepDays) {
  const days = keepDays == null ? getAuditRetention().keep_days : Math.max(0, Number(keepDays) || 0)
  if (!days) return 0
  const cutoff = new Date()
  cutoff.setDate(cutoff.getDate() - days)
  const pad = (n) => String(n).padStart(2, '0')
  const stamp = `${cutoff.getFullYear()}-${pad(cutoff.getMonth() + 1)}-${pad(cutoff.getDate())} ${pad(cutoff.getHours())}:${pad(cutoff.getMinutes())}:${pad(cutoff.getSeconds())}`
  return db.prepare('DELETE FROM web_audit_logs WHERE created_at < ?').run(stamp).changes
}

/* ---------- 初始化默认数据 ---------- */

const SOURCE_LABELS = {
  avd: '阿里云 AVD', chaitin: '长亭漏洞库', nox: '微步 Nox', oscs: 'OSCS 开源安全',
  threatbook: '微步威胁情报', seebug: 'Seebug', struts2: 'Struts2', kev: 'CISA KEV',
  venustech: '启明星辰', nvd: 'NVD / CVE', cnvd: 'CNVD 国家漏洞库',
}

function parseConfigSources() {
  try {
    const text = fs.readFileSync(CONFIG_PATH, 'utf8')
    const m = text.match(/^sources:\s*\[(.*?)\]/m)
    if (!m) return []
    return m[1].split(',').map((s) => s.trim().replace(/^["']|["']$/g, '')).filter(Boolean)
  } catch {
    return []
  }
}

function initSystem() {
  const userCount = db.prepare('SELECT count(*) n FROM web_users').get().n
  if (userCount === 0) {
    db.prepare(`INSERT INTO web_users (username, password_hash, role, display_name, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, 'active', ?, ?)`)
      .run('admin', hashPassword('admin123'), 'admin', '系统管理员', now(), now())
    console.log('[init] 已创建默认管理员 admin / admin123（请登录后立即修改密码）')
  }

  const sec = db.prepare("SELECT value FROM web_settings WHERE key = 'session_secret'").get()
  if (!sec) {
    db.prepare('INSERT INTO web_settings (key, value, updated_at) VALUES (?, ?, ?)')
      .run('session_secret', crypto.randomBytes(32).toString('hex'), now())
  }

  // 数据源卡片：首次初始化从 config.yaml 播种；此后每次启动补种缺失的已知源
  // （enabled=0 表示未启用，用户可在页面上打开开关，开关会写回 config.yaml）
  const existing = new Set(db.prepare('SELECT name FROM web_sources').all().map((r) => r.name))
  const insertMissing = db.prepare(`INSERT OR IGNORE INTO web_sources (name, label, enabled, created_at, updated_at)
                                   VALUES (?, ?, ?, ?, ?)`)
  const configSources = new Set(parseConfigSources())
  for (const name of Object.keys(SOURCE_LABELS)) {
    if (existing.has(name)) continue
    const enabled = configSources.has(name) ? 1 : 0
    insertMissing.run(name, SOURCE_LABELS[name], enabled, now(), now())
  }
  for (const name of configSources) {
    if (!existing.has(name)) {
      insertMissing.run(name, SOURCE_LABELS[name] || name, 1, now(), now())
    }
  }
}

initSystem()

export function getSessionSecret() {
  return db.prepare("SELECT value FROM web_settings WHERE key = 'session_secret'").get().value
}

export { SOURCE_LABELS }

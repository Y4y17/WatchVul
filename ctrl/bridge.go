package ctrl

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zema1/watchvuln/push"
)

// bridgeSchema 与 dashboard/server/db.js 中的表结构保持一致。
// 仅 SQLite 模式启用；mysql/postgres 部署时桥接层自动禁用，不影响采集器原有行为。
const bridgeSchema = `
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
  review_status TEXT NOT NULL DEFAULT 'pending',
  reviewer TEXT NOT NULL DEFAULT '',
  review_note TEXT NOT NULL DEFAULT '',
  reviewed_at TEXT NOT NULL DEFAULT '',
  sync_status TEXT NOT NULL DEFAULT 'not_synced',
  doc_version INTEGER NOT NULL DEFAULT 1,
  error TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_web_ai_docs_created ON web_ai_docs(created_at);
CREATE INDEX IF NOT EXISTS idx_web_ai_docs_related ON web_ai_docs(related);
CREATE INDEX IF NOT EXISTS idx_web_ai_docs_review ON web_ai_docs(review_status);
CREATE INDEX IF NOT EXISTS idx_web_ai_docs_sync ON web_ai_docs(sync_status);
`

type bridgeLogLine struct {
	level     string
	message   string
	createdAt string
}

type bridgePushContext struct {
	key      string
	title    string
	severity string
}

// collectStats 记录一次巡检各阶段的计数，供 Web 端展示巡检结果。
type collectStats struct {
	Found            int
	AIFound          int
	AIGenerated      int
	AIDegraded       int
	SkippedNonAI     int
	Pushed           int
	SkippedFiltered  int
	SkippedDuplicate int
	SkippedPushed    int
	PushFailed       int
	VulnCount        int
	Sources          map[string]int
	duration         time.Duration
}

func (s *collectStats) sourceJSON() string {
	if s == nil || len(s.Sources) == 0 {
		return "{}"
	}
	parts := make([]string, 0, len(s.Sources))
	for k, v := range s.Sources {
		b, _ := json.Marshal(k)
		parts = append(parts, fmt.Sprintf("%s:%d", b, v))
	}
	sort.Strings(parts)
	return "{" + strings.Join(parts, ",") + "}"
}

func (s *collectStats) summary() string {
	if s == nil {
		return ""
	}
	return fmt.Sprintf("候选 %d · AI报告 %d · AI降级 %d · 非AI跳过 %d · 推送 %d · 重复跳过 %d · 已推送跳过 %d · 过滤跳过 %d · 推送失败 %d",
		s.Found, s.AIGenerated, s.AIDegraded, s.SkippedNonAI, s.Pushed, s.SkippedDuplicate, s.SkippedPushed, s.SkippedFiltered, s.PushFailed)
}

// Bridge 是 Go 采集器与 Web 控制台之间的只读数据桥。
// 采集器写入状态/日志/推送明细并消费 Web 下发的命令；Web 不直接控制进程。
type Bridge struct {
	db          *sql.DB
	enabled     bool
	version     string
	interval    time.Duration
	sourceCount int
	startedAt   time.Time

	mu              sync.Mutex
	current         *bridgePushContext
	logCh           chan bridgeLogLine
	testPushFunc    func() (string, error)
	collectNowFunc  func(int64) (string, error)
	aiBootstrapFunc func(int64, string) (string, error)

	logMu    sync.Mutex
	lineBuf  strings.Builder
	initDone chan struct{}
	initOnce sync.Once
}

var bridgeLevelRE = regexp.MustCompile(`(?i)\b(debug|info|warning|warn|error|fatal|panic)\b`)

func bridgeNow() string {
	return time.Now().Format("2006-01-02 15:04:05")
}

// ensureAIDocReviewColumns 兼容旧数据库：即使 Web 端 Schema v5 尚未执行，
// 采集器也能安全写入审核字段（Web 端迁移会检测列已存在并跳过）。
func ensureAIDocReviewColumns(db *sql.DB) error {
	rows, err := db.Query(`PRAGMA table_info(web_ai_docs)`)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt any
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		have[name] = true
	}
	rows.Close()

	add := []struct{ name, ddl string }{
		{"review_status", "TEXT NOT NULL DEFAULT 'pending'"},
		{"reviewer", "TEXT NOT NULL DEFAULT ''"},
		{"review_note", "TEXT NOT NULL DEFAULT ''"},
		{"reviewed_at", "TEXT NOT NULL DEFAULT ''"},
		{"sync_status", "TEXT NOT NULL DEFAULT 'not_synced'"},
		{"doc_version", "INTEGER NOT NULL DEFAULT 1"},
	}
	for _, col := range add {
		if have[col.name] {
			continue
		}
		if _, err := db.Exec("ALTER TABLE web_ai_docs ADD COLUMN " + col.name + " " + col.ddl); err != nil {
			return err
		}
	}
	_, err = db.Exec(`CREATE INDEX IF NOT EXISTS idx_web_ai_docs_review ON web_ai_docs(review_status);
		CREATE INDEX IF NOT EXISTS idx_web_ai_docs_sync ON web_ai_docs(sync_status)`)
	return err
}

func NewBridge(conn string, version string, interval time.Duration, sourceCount int) *Bridge {
	b := &Bridge{
		version:     version,
		interval:    interval,
		sourceCount: sourceCount,
		startedAt:   time.Now(),
		logCh:       make(chan bridgeLogLine, 2048),
	}

	u, err := url.Parse(conn)
	if err != nil || u.Scheme != "sqlite" && u.Scheme != "sqlite3" {
		b.logDisabled("non-sqlite database, web bridge disabled")
		return b
	}
	path := u.Host + u.Path
	if path == "" {
		b.logDisabled("empty sqlite path, web bridge disabled")
		return b
	}
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	dsn := fmt.Sprintf("file:%s?cache=shared&_pragma=busy_timeout(8000)&_pragma=journal_mode(WAL)", filepath.ToSlash(path))

	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		b.logDisabled(fmt.Sprintf("open bridge db failed: %v", err))
		return b
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if _, err = db.Exec(bridgeSchema); err != nil {
		db.Close()
		b.logDisabled(fmt.Sprintf("init bridge tables failed: %v", err))
		return b
	}
	if err = ensureAIDocReviewColumns(db); err != nil {
		db.Close()
		b.logDisabled(fmt.Sprintf("init ai doc review columns failed: %v", err))
		return b
	}
	b.db = db
	b.enabled = true
	push.Observer = b.HandlePush
	// 上次进程被强杀时可能留下 running 状态的命令，启动时标记为失败，避免前端一直等待。
	db.Exec(`UPDATE web_commands SET status='failed', error='采集器重启，命令已取消', finished_at=? WHERE status='running'`, bridgeNow())

	_, err = db.Exec(`INSERT INTO web_collector_status
		(id, pid, version, started_at, heartbeat_at, state, interval, source_count)
		VALUES (1, ?, ?, ?, ?, 'idle', ?, ?)
		ON CONFLICT(id) DO UPDATE SET
		  pid=excluded.pid, version=excluded.version, started_at=excluded.started_at,
		  heartbeat_at=excluded.heartbeat_at, state='idle', last_error='',
		  interval=excluded.interval, source_count=excluded.source_count`,
		os.Getpid(), version, bridgeNow(), bridgeNow(), interval.String(), sourceCount)
	if err != nil {
		fmt.Printf("[bridge] write initial status failed: %v\n", err)
	}

	go b.consumeLogs()

	// 初始化数据库可能耗时 1-2 分钟，这期间也要保持心跳，否则 Web 端误判为离线。
	b.initDone = make(chan struct{})
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-b.initDone:
				return
			case <-ticker.C:
				b.db.Exec(`UPDATE web_collector_status SET heartbeat_at=?, state='initializing' WHERE id=1`, bridgeNow())
			}
		}
	}()
	return b
}

func (b *Bridge) logDisabled(reason string) {
	fmt.Printf("[bridge] %s\n", reason)
}

// Write 实现 io.Writer，挂到 golog 上把运行日志镜像入库。
// golog 会把一行拆成多次 Write，因此这里按换行符重新组装完整行。
func (b *Bridge) Write(p []byte) (int, error) {
	if b.enabled {
		b.logMu.Lock()
		b.lineBuf.Write(p)
		text := b.lineBuf.String()
		parts := strings.Split(text, "\n")
		b.lineBuf.Reset()
		if len(parts) > 0 {
			b.lineBuf.WriteString(parts[len(parts)-1])
			parts = parts[:len(parts)-1]
		}
		if b.lineBuf.Len() > 8192 {
			b.lineBuf.Reset()
		}
		b.logMu.Unlock()

		for _, line := range parts {
			line = strings.TrimSpace(strings.TrimRight(line, "\r"))
			if line == "" {
				continue
			}
			level := "info"
			if m := bridgeLevelRE.FindString(line); m != "" {
				level = strings.ToLower(m)
				if level == "warning" {
					level = "warn"
				}
			}
			select {
			case b.logCh <- bridgeLogLine{level: level, message: line, createdAt: bridgeNow()}:
			default:
				// 日志洪峰时丢弃，绝不阻塞采集器
			}
		}
	}
	return len(p), nil
}

func (b *Bridge) consumeLogs() {
	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()
	buf := make([]bridgeLogLine, 0, 64)
	for {
		select {
		case line := <-b.logCh:
			buf = append(buf, line)
			if len(buf) >= 64 {
				b.flushLogs(buf)
				buf = buf[:0]
			}
		case <-ticker.C:
			if len(buf) > 0 {
				b.flushLogs(buf)
				buf = buf[:0]
			}
		}
	}
}

func (b *Bridge) flushLogs(lines []bridgeLogLine) {
	if !b.enabled || len(lines) == 0 {
		return
	}
	tx, err := b.db.Begin()
	if err != nil {
		return
	}
	stmt, err := tx.Prepare(`INSERT INTO web_logs (level, message, created_at) VALUES (?, ?, ?)`)
	if err != nil {
		tx.Rollback()
		return
	}
	for _, l := range lines {
		stmt.Exec(l.level, l.message, l.createdAt)
	}
	stmt.Close()
	tx.Commit()
}

// SetRuntime 同步热加载后的巡检周期与数据源数量，下一次心跳会写回 Web 状态表。
func (b *Bridge) SetRuntime(interval time.Duration, sourceCount int) {
	if !b.enabled || interval <= 0 {
		return
	}
	b.mu.Lock()
	b.interval = interval
	b.sourceCount = sourceCount
	b.mu.Unlock()
}

// Heartbeat 更新采集器心跳。
func (b *Bridge) Heartbeat(state, lastErr string) {
	if !b.enabled {
		return
	}
	b.mu.Lock()
	interval := b.interval.String()
	sourceCount := b.sourceCount
	b.mu.Unlock()
	b.db.Exec(`UPDATE web_collector_status SET
		pid=?, version=?, heartbeat_at=?, state=?, last_error=?, interval=?,
		source_count=? WHERE id=1`,
		os.Getpid(), b.version, bridgeNow(), state, lastErr, interval, sourceCount)
}

func (b *Bridge) SetVulnCount(n int) {
	if !b.enabled {
		return
	}
	b.db.Exec(`UPDATE web_collector_status SET vuln_count=? WHERE id=1`, n)
}

func (b *Bridge) MarkRunStart() {
	if !b.enabled {
		return
	}
	b.db.Exec(`UPDATE web_collector_status SET state='collecting', last_run_at=? WHERE id=1`, bridgeNow())
}

func (b *Bridge) MarkRunEnd(err error, next time.Time) {
	if !b.enabled {
		return
	}
	lastErr := ""
	state := "idle"
	if err != nil {
		lastErr = err.Error()
	}
	b.db.Exec(`UPDATE web_collector_status SET state=?, last_error=?, next_run_at=? WHERE id=1`,
		state, lastErr, next.Format("2006-01-02 15:04:05"))
}

func (b *Bridge) MarkNextRun(t time.Time) {
	if !b.enabled {
		return
	}
	b.db.Exec(`UPDATE web_collector_status SET next_run_at=? WHERE id=1`, t.Format("2006-01-02 15:04:05"))
}

// StartCollectRun 创建一条巡检记录，返回记录 ID。
func (b *Bridge) StartCollectRun(trigger string, commandID int64) int64 {
	if !b.enabled {
		return 0
	}
	res, err := b.db.Exec(`INSERT INTO web_collect_runs (trigger, command_id, status, started_at)
		VALUES (?, ?, 'running', ?)`, trigger, commandID, bridgeNow())
	if err != nil {
		return 0
	}
	id, _ := res.LastInsertId()
	return id
}

// FinishCollectRun 回写巡检统计结果。
func (b *Bridge) FinishCollectRun(id int64, stats *collectStats, runErr error) {
	if !b.enabled || id == 0 {
		return
	}
	status, errText := "done", ""
	if runErr != nil {
		status, errText = "failed", runErr.Error()
	}
	if len(errText) > 1000 {
		errText = errText[:1000]
	}
	b.db.Exec(`UPDATE web_collect_runs SET
		status=?, finished_at=?, duration_ms=?, found=?, pushed=?, skipped_filtered=?,
		skipped_duplicate=?, skipped_pushed=?, push_failed=?, vuln_count=?, sources=?, error=?
		WHERE id=?`,
		status, bridgeNow(), stats.duration.Milliseconds(), stats.Found, stats.Pushed,
		stats.SkippedFiltered, stats.SkippedDuplicate, stats.SkippedPushed, stats.PushFailed,
		stats.VulnCount, stats.sourceJSON(), errText, id)
}

func (b *Bridge) MarkSleeping() {
	if !b.enabled {
		return
	}
	b.db.Exec(`UPDATE web_collector_status SET state='sleeping', heartbeat_at=? WHERE id=1`, bridgeNow())
}

// BeginPush / EndPush 标记当前推送对应的漏洞，供 Observer 写入明细。
func (b *Bridge) BeginPush(key, title, severity string) {
	if !b.enabled {
		return
	}
	b.mu.Lock()
	b.current = &bridgePushContext{key: key, title: title, severity: severity}
	b.mu.Unlock()
}

func (b *Bridge) EndPush() {
	if !b.enabled {
		return
	}
	b.mu.Lock()
	b.current = nil
	b.mu.Unlock()
}

// AIDocSaveOptions 控制 AI 文档落库时的审核/同步状态。
// 默认（零值）保持原来的「待审核、未同步」，自动生成并推送成功的文档用 AutoApprovedOptions。
type AIDocSaveOptions struct {
	ReviewStatus string
	SyncStatus   string
	Reviewer     string
	ReviewNote   string
	ReviewedAt   string
}

// AutoApprovedOptions 返回自动分析成功且已推送的文档状态。
func AutoApprovedOptions() AIDocSaveOptions {
	return AIDocSaveOptions{
		ReviewStatus: "approved",
		SyncStatus:   "synced",
		Reviewer:     "auto",
		ReviewNote:   "自动生成并推送（非降级文档）",
		ReviewedAt:   bridgeNow(),
	}
}

// SaveAIDoc 写入 AI 判定与情报文档，同一漏洞重复生成时覆盖，默认进入待审核。
func (b *Bridge) SaveAIDoc(vulnKey, title, severity, cve string, j AIJudgment, doc *AIDocument, markdown, docPath, model, errText string) {
	b.SaveAIDocWithOptions(vulnKey, title, severity, cve, j, doc, markdown, docPath, model, errText, AIDocSaveOptions{})
}

// SaveAIDocAutoApproved 保存已自动生成并推送成功的文档，跳过人工审核。
func (b *Bridge) SaveAIDocAutoApproved(vulnKey, title, severity, cve string, j AIJudgment, doc *AIDocument, markdown, docPath, model string) {
	b.SaveAIDocWithOptions(vulnKey, title, severity, cve, j, doc, markdown, docPath, model, "", AutoApprovedOptions())
}

// SaveAIDocWithOptions 是 SaveAIDoc 的可配置版本，供自动审核与人工审核共用。
func (b *Bridge) SaveAIDocWithOptions(vulnKey, title, severity, cve string, j AIJudgment, doc *AIDocument, markdown, docPath, model, errText string, opts AIDocSaveOptions) {
	if !b.enabled {
		return
	}
	docJSON := ""
	if doc != nil {
		if raw, err := json.Marshal(doc); err == nil {
			docJSON = string(raw)
		}
	}
	status := "done"
	if errText != "" {
		status = "failed"
	}
	ts := bridgeNow()
	if opts.ReviewStatus == "" {
		opts.ReviewStatus = "pending"
	}
	if opts.SyncStatus == "" {
		opts.SyncStatus = "not_synced"
	}
	if opts.ReviewedAt == "" && opts.ReviewStatus == "approved" {
		opts.ReviewedAt = ts
	}
	// 每次生成（含重新生成）都覆盖审核状态：新文档必须重新走对应流程。
	_, err := b.db.Exec(`INSERT INTO web_ai_docs
		(vuln_key, title, severity, cve, related, confidence, product, category, reason,
		 judgment_source, doc_json, doc_markdown, doc_path, model, status,
		 review_status, reviewer, review_note, reviewed_at, sync_status,
		 error, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(vuln_key) DO UPDATE SET
		 title=excluded.title, severity=excluded.severity, cve=excluded.cve,
		 related=excluded.related, confidence=excluded.confidence, product=excluded.product,
		 category=excluded.category, reason=excluded.reason, judgment_source=excluded.judgment_source,
		 doc_json=excluded.doc_json, doc_markdown=excluded.doc_markdown, doc_path=excluded.doc_path,
		 model=excluded.model, status=excluded.status,
		 review_status=excluded.review_status, reviewer=excluded.reviewer,
		 review_note=excluded.review_note, reviewed_at=excluded.reviewed_at,
		 sync_status=excluded.sync_status,
		 doc_version=web_ai_docs.doc_version+1,
		 error=excluded.error, updated_at=excluded.updated_at`,
		vulnKey, title, severity, cve, boolToInt(j.Related), j.Confidence, j.Product, j.Category, j.Reason,
		j.Source, docJSON, markdown, docPath, model, status,
		opts.ReviewStatus, opts.Reviewer, opts.ReviewNote, opts.ReviewedAt, opts.SyncStatus,
		errText, ts, ts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[bridge] save ai doc failed: %v\n", err)
	}
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

// HandlePush 实现 push.ObserverFunc，逐渠道记录真实结果。
func (b *Bridge) HandlePush(channel, kind string, err error, duration time.Duration) {
	if !b.enabled {
		return
	}
	b.mu.Lock()
	ctx := b.current
	b.mu.Unlock()

	key, title, severity := "", "Web 连通性测试", ""
	if ctx != nil {
		key, title, severity = ctx.key, ctx.title, ctx.severity
	}
	status, errText := "success", ""
	if err != nil {
		status, errText = "failed", err.Error()
	}
	if len(errText) > 1000 {
		errText = errText[:1000]
	}
	b.db.Exec(`INSERT INTO web_push_logs
		(vuln_key, title, severity, channel, kind, status, error, duration_ms, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		key, title, severity, channel, kind, status, errText, duration.Milliseconds(), bridgeNow())
}

// PollCommand 取出一条待执行命令，执行后回写结果。
func (b *Bridge) PollCommand(handler func(cmdType, payload string, commandID int64) (string, error)) {
	if !b.enabled {
		return
	}
	var id int64
	var cmdType, payload string
	err := b.db.QueryRow(`SELECT id, type, payload FROM web_commands WHERE status='pending' ORDER BY id LIMIT 1`).Scan(&id, &cmdType, &payload)
	if err != nil {
		return
	}
	res, err := b.db.Exec(`UPDATE web_commands SET status='running' WHERE id=? AND status='pending'`, id)
	if n, _ := res.RowsAffected(); n == 0 {
		return
	}

	// 命令可能在后台执行数分钟（如手动巡检），必须在独立协程中执行，不能阻塞心跳轮询。
	go func() {
		defer func() {
			if r := recover(); r != nil {
				b.db.Exec(`UPDATE web_commands SET status='failed', error=?, finished_at=? WHERE id=?`,
					fmt.Sprintf("命令执行异常: %v", r), bridgeNow(), id)
			}
		}()
		result, handlerErr := handler(cmdType, payload, id)
		errText := ""
		if handlerErr != nil {
			errText = handlerErr.Error()
		}
		b.db.Exec(`UPDATE web_commands SET status=?, result=?, error=?, finished_at=? WHERE id=?`,
			map[bool]string{true: "failed", false: "done"}[handlerErr != nil], result, errText, bridgeNow(), id)
	}()
}

// Run 启动心跳与命令轮询循环，由 WatchVulnApp.Run 调用。
func (b *Bridge) Run(ctx context.Context, state func() (string, string)) {
	if !b.enabled {
		return
	}
	b.initOnce.Do(func() { close(b.initDone) })
	b.Heartbeat("idle", "")
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s, lastErr := state()
			b.Heartbeat(s, lastErr)
			b.PollCommand(b.commandHandler())
		}
	}
}

// commandHandler 返回生产命令分派器（Run 与测试共用同一份实现）。
func (b *Bridge) commandHandler() func(string, string, int64) (string, error) {
	return func(cmdType, payload string, commandID int64) (string, error) {
		switch cmdType {
		case "test_push":
			if b.testPushFunc == nil {
				return "", fmt.Errorf("test push handler not installed")
			}
			return b.testPushFunc()
		case "collect_now":
			if b.collectNowFunc == nil {
				return "", fmt.Errorf("collect handler not installed")
			}
			return b.collectNowFunc(commandID)
		case "ai_bootstrap":
			if b.aiBootstrapFunc == nil {
				return "", fmt.Errorf("ai bootstrap handler not installed")
			}
			return b.aiBootstrapFunc(commandID, payload)
		default:
			return "", fmt.Errorf("unknown command: %s", cmdType)
		}
	}
}

// SetTestPushHandler 由 WatchVulnApp 注入实际推送逻辑。
func (b *Bridge) SetTestPushHandler(fn func() (string, error)) {
	b.testPushFunc = fn
}

// SetCollectNowHandler 由 WatchVulnApp 注入立即巡检逻辑。
func (b *Bridge) SetCollectNowHandler(fn func(int64) (string, error)) {
	b.collectNowFunc = fn
}

// SetAIBootstrapHandler 由 WatchVulnApp 注入 AI 深度报告初始化逻辑。
func (b *Bridge) SetAIBootstrapHandler(fn func(int64, string) (string, error)) {
	b.aiBootstrapFunc = fn
}

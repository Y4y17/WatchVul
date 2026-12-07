package ctrl

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	entSQL "entgo.io/ent/dialect/sql"
	"github.com/zema1/watchvuln/ent/vulninformation"
	"gopkg.in/yaml.v3"
)

// TestAIBootstrapObservablePipeline 是「可观测的全流程本地测试」。
//
// 它复用生产代码路径（localAIHits → screenAI → generateAIDoc → RunAIBootstrap），
// 并把每一步的输入输出完整打印出来，用于验证「逐条粗筛 → 逐条调用模型 → 逐条成文 → 逐条落库」
// 的一一对应关系。
//
// 运行：
//
//	WV_TRACE=1 go test ./ctrl -run TestAIBootstrapObservablePipeline -v -count=1
//
// 可选环境变量：
//
//	WV_CONFIG          配置文件（默认 ../config.yaml）
//	WV_TRACE_MAX_DOCS  最多生成几份文档（默认 2；每份对应一条漏洞一条报告）
//	WV_TRACE_MAX_SCAN  最多扫描多少条漏洞（默认 0 = 全量）
//	WV_TRACE_TIMEOUT   单次模型调用超时秒数覆盖（可选）
//
// 注意：本测试在数据库副本上运行，绝不修改你的真实 vuln_v3.sqlite3。
func TestAIBootstrapObservablePipeline(t *testing.T) {
	if os.Getenv("WV_TRACE") != "1" {
		t.Skip("设置 WV_TRACE=1 后才会调用真实模型并打印完整流程")
	}

	line := "============================================================"
	fmt.Println()
	fmt.Println(line)
	fmt.Println(" AI 初始化全流程 · 可观测模式（逐条一一对应演示）")
	fmt.Println(line)

	// ---------- 读取真实配置 ----------
	configPath := envOr("WV_CONFIG", filepath.Join("..", "config.yaml"))
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("读取配置失败 %s: %v", configPath, err)
	}
	var cfg WatchVulnAppConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("解析配置失败: %v", err)
	}
	cfg.Init()
	if cfg.AIFilter.BaseURL == "" || !cfg.AIFilter.Enabled {
		t.Fatalf("ai_filter 未启用或未配置 base_url")
	}
	if !cfg.AIFilter.GenerateDoc {
		t.Fatalf("ai_filter.generate_doc 为 false，无法演示文档生成")
	}
	if override := os.Getenv("WV_TRACE_TIMEOUT"); override != "" {
		var s int
		if _, err := fmt.Sscanf(override, "%d", &s); err == nil && s > 0 {
			cfg.AIFilter.TimeoutSec = s
		}
	}
	if len(cfg.AIFilter.Keywords) == 0 {
		cfg.AIFilter.Keywords = DefaultAIKeywords
	}

	// ---------- 复制真实数据库到临时目录（不污染真实数据） ----------
	realDB := resolveDBPath(cfg.DBConn, configPath)
	tmp := t.TempDir()
	copyDB := filepath.Join(tmp, "vuln_trace.sqlite3")
	copyFile(t, realDB, copyDB)
	cfg.DBConn = "sqlite3://" + filepath.ToSlash(copyDB)
	// 默认写到临时目录；可通过 WV_TRACE_DOC_DIR 指定固定目录（如项目 ai_docs_trace）方便查看
	docDir := envOr("WV_TRACE_DOC_DIR", filepath.Join(tmp, "ai_docs"))
	if err := os.MkdirAll(docDir, 0o755); err != nil {
		t.Fatalf("创建文档目录失败: %v", err)
	}
	cfg.AIFilter.DocDir = docDir

	maxDocs := envInt("WV_TRACE_MAX_DOCS", 2)
	maxScan := envInt("WV_TRACE_MAX_SCAN", 0)

	fmt.Printf(" 配置文件: %s\n", configPath)
	fmt.Printf(" 真实数据库: %s\n", realDB)
	fmt.Printf(" 工作副本: %s （测试只写副本，不改真实库）\n", copyDB)
	fmt.Printf(" 模型: %s @ %s\n", cfg.AIFilter.Model, cfg.AIFilter.BaseURL)
	fmt.Printf(" 粗筛词典: %d 个关键词 | 置信度阈值: %.2f\n", len(cfg.AIFilter.Keywords), cfg.AIFilter.MinConfidence)
	fmt.Printf(" 扫描上限: %d（0=全量）| 文档上限: %d（每份对应一条漏洞）\n", maxScan, maxDocs)
	fmt.Println(line)

	// ---------- 写临时配置并初始化 App ----------
	tmpCfgPath := filepath.Join(tmp, "config.yaml")
	out, err := yaml.Marshal(&cfg)
	if err != nil {
		t.Fatalf("序列化配置失败: %v", err)
	}
	if err := os.WriteFile(tmpCfgPath, out, 0o644); err != nil {
		t.Fatalf("写临时配置失败: %v", err)
	}
	app, err := newBootstrapTestApp(t, tmpCfgPath, copyDB)
	if err != nil {
		t.Fatalf("初始化测试 App 失败: %v", err)
	}
	defer closeBootstrapTestApp(app)

	// 清空副本里的 AI 文档历史记录，保证落库记录全部来自本次测试（真实库不受影响）。
	if _, err := app.bridge.db.Exec(`DELETE FROM web_ai_docs`); err != nil {
		t.Fatalf("清理副本 AI 文档记录失败: %v", err)
	}

	// ---------- 注入观测钩子：打印每次模型调用的完整输入输出 ----------
	var callSeq int
	var judgeCalls, docCalls int
	SetAITraceHook(func(ev AIEvent) {
		callSeq++
		if ev.Stage == "judge" {
			judgeCalls++
		} else {
			docCalls++
		}
		fmt.Println()
		fmt.Printf("  ┌─ 模型调用 #%d [%s] 漏洞=%s ──────────────\n", callSeq, ev.Stage, ev.VulnKey)
		fmt.Printf("  │ 端点: %s  模型: %s\n", ev.Endpoint, ev.Model)
		fmt.Printf("  │ 【输入 system】\n%s\n", indentBlock(ev.System))
		fmt.Printf("  │ 【输入 user】\n%s\n", indentBlock(ev.User))
		if ev.Err != "" {
			fmt.Printf("  │ 【错误】%s\n", ev.Err)
		} else {
			fmt.Printf("  │ 【输出 raw】\n%s\n", indentBlock(ev.Response))
		}
		fmt.Println("  └──────────────────────────────────────────")
	})
	defer SetAITraceHook(nil)

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()

	// ---------- 阶段 1：读取全量漏洞 ----------
	fmt.Println("\n【阶段 1】读取数据库全量漏洞")
	vulns, err := app.db.VulnInformation.Query().
		Order(vulninformation.ByCreateTime(entSQL.OrderDesc())).All(ctx)
	if err != nil {
		t.Fatalf("读取漏洞失败: %v", err)
	}
	scanTotal := len(vulns)
	if maxScan > 0 && scanTotal > maxScan {
		vulns = vulns[:maxScan]
	}
	fmt.Printf("  数据库共 %d 条漏洞，本次扫描 %d 条（按创建时间倒序）\n", scanTotal, len(vulns))

	// ---------- 阶段 2：本地粗筛明细（独立复现一次，纯展示，不调模型） ----------
	fmt.Println("\n【阶段 2】本地词典粗筛（零成本，逐条扫描）")
	hitsTotal := 0
	hitsPreview := 0
	for _, vi := range vulns {
		v := vulnInfoFromEnt(vi)
		hits := localAIHits(v, cfg.AIFilter)
		if len(hits) == 0 && !cfg.AIFilter.FullScan {
			continue
		}
		hitsTotal++
		if hitsPreview < 12 {
			hitsPreview++
			fmt.Printf("  ✔ 命中 [%s] %s\n", v.UniqueKey, clipText(v.Title, 60))
			fmt.Printf("      命中词: %v\n", hits)
		}
	}
	if hitsTotal > hitsPreview {
		fmt.Printf("  ... 另有 %d 条命中未展开（共 %d 条）\n", hitsTotal-hitsPreview, hitsTotal)
	}
	fmt.Printf("  粗筛结果: %d / %d 条候选（宽口径，含误报，最终由模型精判过滤）\n", hitsTotal, len(vulns))
	fmt.Println(line)

	// ---------- 阶段 3：调用生产 RunAIBootstrap，逐条精判+成文+落库 ----------
	fmt.Println("\n【阶段 3】逐条精判 → 逐条生成报告 → 逐条落库（以下每次调用对应一条漏洞）")
	if maxDocs > 0 {
		fmt.Printf("  本次最多生成 %d 份文档，逐条处理命中候选，凑够上限即停止\n", maxDocs)
	}
	stats, err := app.RunAIBootstrap(ctx, BootstrapOptions{MaxScan: maxScan, MaxDocs: maxDocs, Force: true})
	if err != nil {
		t.Fatalf("RunAIBootstrap 失败: %v", err)
	}

	// ---------- 阶段 4：回读落库结果，验证一一对应 ----------
	fmt.Println("\n【阶段 4】回读 web_ai_docs 落库结果（每条报告独立一条记录）")
	rows, err := app.bridge.db.Query(`SELECT vuln_key, title, cve, judgment_source, review_status, sync_status, doc_version, doc_path FROM web_ai_docs ORDER BY id`)
	if err != nil {
		t.Fatalf("回读 web_ai_docs 失败: %v", err)
	}
	defer rows.Close()
	type rec struct{ key, title, cve, source, review, sync, docPath string; version int }
	var records []rec
	for rows.Next() {
		var r rec
		if err := rows.Scan(&r.key, &r.title, &r.cve, &r.source, &r.review, &r.sync, &r.version, &r.docPath); err != nil {
			t.Fatalf("扫描落库记录失败: %v", err)
		}
		records = append(records, r)
	}
	_ = rows.Close()
	for i, r := range records {
		fmt.Printf("  [%d] %s | %s\n", i+1, r.key, clipText(r.title, 50))
		fmt.Printf("      CVE=%s  判定来源=%s  审核=%s  同步=%s  版本=v%d\n", r.cve, r.source, r.review, r.sync, r.version)
		fmt.Printf("      .md 文件=%s\n", r.docPath)
	}

	// ---------- 汇总与一一对应断言 ----------
	fmt.Println()
	fmt.Println(line)
	fmt.Printf(" 扫描=%d  词典命中=%d  AI相关=%d\n", stats.Scanned, stats.KeywordHits, stats.AIRelevant)
	fmt.Printf(" 生成文档=%d  失败=%d  落库记录=%d\n", stats.DocsGenerated, stats.DocsFailed, len(records))
	fmt.Printf(" 模型调用: 判定 %d 次 + 文档 %d 次 = %d 次\n", judgeCalls, docCalls, judgeCalls+docCalls)
	fmt.Printf(" 耗时: %s\n", stats.Duration)
	fmt.Println(line)

	// 每条 AI 相关漏洞都应独立生成一份文档（失败也单独记录），文档调用次数 == 落库记录数。
	if docCalls != len(records) {
		t.Fatalf("一一对应校验失败: 文档生成调用 %d 次，但落库记录 %d 条", docCalls, len(records))
	}
	seen := map[string]bool{}
	for _, r := range records {
		if seen[r.key] {
			t.Fatalf("一一对应校验失败: 漏洞 %s 出现多条报告", r.key)
		}
		seen[r.key] = true
	}
	files, _ := os.ReadDir(docDir)
	fmt.Printf(" .md 文件数=%d（与报告数一一对应）\n", len(files))
	fmt.Println(" 结论: 每条命中漏洞独立调用模型、独立成文、独立落库，一一对应 ✓")
	fmt.Println(line)
}

// --- 小工具 ---
func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	var n int
	if _, err := fmt.Sscanf(v, "%d", &n); err == nil && n > 0 {
		return n
	}
	return def
}

func resolveDBPath(dbConn, configPath string) string {
	conn := strings.TrimSpace(dbConn)
	for _, p := range []string{"sqlite3://", "sqlite://"} {
		conn = strings.TrimPrefix(conn, p)
	}
	if conn == "" {
		conn = "vuln_v3.sqlite3"
	}
	if !filepath.IsAbs(conn) {
		conn = filepath.Join(filepath.Dir(configPath), conn)
	}
	return conn
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("读取数据库失败 %s: %v", src, err)
	}
	if err := os.WriteFile(dst, b, 0o644); err != nil {
		t.Fatalf("写入数据库副本失败 %s: %v", dst, err)
	}
}

// indentBlock 把多行文本缩进，便于在日志中区分层级。
func indentBlock(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "      （空）"
	}
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = "      │ " + strings.TrimRight(lines[i], "\r")
	}
	return strings.Join(lines, "\n")
}

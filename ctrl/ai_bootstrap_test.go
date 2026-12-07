package ctrl

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	entSql "entgo.io/ent/dialect/sql"
	"github.com/kataras/golog"
	"github.com/zema1/watchvuln/ent"
	"gopkg.in/yaml.v3"
)

// TestRunAIBootstrapWithMockModel 用 mock 大模型 + 临时 SQLite 跑完整初始化流程：
// 读全量漏洞 → 词典粗筛 → 模型精判 → 六字段文档 → .md 落盘 → web_ai_docs 待审核。
func TestRunAIBootstrapWithMockModel(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "vuln.sqlite3")
	docDir := filepath.Join(tmp, "docs")

	// mock 模型：判定请求返回 AI 相关，文档请求返回六字段 JSON
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(body), "判定") || strings.Contains(string(body), "相关") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"message": map[string]string{
					"content": `{"related":true,"confidence":0.95,"product":"Dify","category":"ai-native","reason":"Dify 是 LLM 应用开发平台"}`,
				}}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{
				"content": `{"name":"Dify RCE","product":"Dify 1.2.0","affected_version":"1.2.0","detail":"工作流代码节点缺少沙箱","poc":"暂无公开 POC","fix":"升级至 1.2.1"}`,
			}}},
		})
	}))
	defer srv.Close()

	// 准备配置：db_conn 指向临时库，ai_filter 指向 mock 模型
	configPath := filepath.Join(tmp, "config.yaml")
	cfg := struct {
		DBConn   string         `yaml:"db_conn"`
		AIFilter AIFilterConfig `yaml:"ai_filter"`
	}{
		DBConn: "sqlite3://" + filepath.ToSlash(dbPath),
		AIFilter: AIFilterConfig{
			Enabled: true, BaseURL: srv.URL, Model: "mock-model",
			TimeoutSec: 5, MinConfidence: 0.6, GenerateDoc: true,
			DocDir: docDir, Keywords: DefaultAIKeywords,
		},
	}
	out, err := yaml.Marshal(&cfg)
	if err != nil {
		t.Fatalf("生成配置失败: %v", err)
	}
	if err := os.WriteFile(configPath, out, 0o644); err != nil {
		t.Fatalf("写配置失败: %v", err)
	}

	// 用 ent + bridge 初始化临时库，插入两条漏洞（一条 AI 相关、一条无关）
	app, err := newBootstrapTestApp(t, configPath, dbPath)
	if err != nil {
		t.Fatalf("初始化测试 App 失败: %v", err)
	}
	defer closeBootstrapTestApp(app)

	aiVuln := testAIVuln()
	for _, v := range []*grabVulnAlias{
		{key: aiVuln.UniqueKey, title: aiVuln.Title, desc: aiVuln.Description, severity: string(aiVuln.Severity), cve: aiVuln.CVE},
		{key: "CVE-2026-00001_X", title: "某路由器固件拒绝服务漏洞", desc: "管理接口存在缓冲区溢出", severity: "高危", cve: "CVE-2026-00001"},
	} {
		if err := app.db.VulnInformation.Create().
			SetKey(v.key).SetTitle(v.title).SetDescription(v.desc).
			SetSeverity(v.severity).SetCve(v.cve).Exec(context.Background()); err != nil {
			t.Fatalf("插入漏洞失败: %v", err)
		}
	}

	stats, err := app.RunAIBootstrap(context.Background(), BootstrapOptions{})
	if err != nil {
		t.Fatalf("RunAIBootstrap 失败: %v", err)
	}
	t.Logf("统计: %+v", stats)

	if stats.Scanned != 2 {
		t.Fatalf("期望扫描 2 条，实际 %d", stats.Scanned)
	}
	if stats.KeywordHits < 1 {
		t.Fatalf("期望至少 1 条词典命中，实际 %d", stats.KeywordHits)
	}
	if stats.AIRelevant < 1 || stats.DocsGenerated < 1 {
		t.Fatalf("期望至少 1 条 AI 相关并生成文档，实际 relevant=%d docs=%d failed=%d",
			stats.AIRelevant, stats.DocsGenerated, stats.DocsFailed)
	}

	// 校验落库：review_status=pending, sync_status=not_synced, 文档六字段齐全
	var reviewStatus, syncStatus, docJSON, markdown string
	err = app.bridge.db.QueryRow(
		`SELECT review_status, sync_status, doc_json, doc_markdown FROM web_ai_docs WHERE vuln_key=?`,
		aiVuln.UniqueKey).Scan(&reviewStatus, &syncStatus, &docJSON, &markdown)
	if err != nil {
		t.Fatalf("回读 web_ai_docs 失败: %v", err)
	}
	if reviewStatus != "pending" || syncStatus != "not_synced" {
		t.Fatalf("落库状态异常: review=%s sync=%s", reviewStatus, syncStatus)
	}
	for _, field := range []string{"漏洞名称", "产品信息", "漏洞影响版本", "漏洞详细信息", "漏洞复现 POC", "漏洞修复意见"} {
		if !strings.Contains(markdown, "## "+field) {
			t.Fatalf("文档缺少字段: %s", field)
		}
	}

	// 校验 .md 文件落盘
	files, err := os.ReadDir(docDir)
	if err != nil || len(files) == 0 {
		t.Fatalf("期望生成 .md 文件，实际 err=%v files=%d", err, len(files))
	}
}

// TestRunAIBootstrapFallbackWhenModelDown 验证模型不可用时降级为词典判定与本地模板文档，
// 流程不中断、仍落库待审核。
func TestRunAIBootstrapFallbackWhenModelDown(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "vuln.sqlite3")
	docDir := filepath.Join(tmp, "docs")

	cfg := struct {
		DBConn   string         `yaml:"db_conn"`
		AIFilter AIFilterConfig `yaml:"ai_filter"`
	}{
		DBConn: "sqlite3://" + filepath.ToSlash(dbPath),
		AIFilter: AIFilterConfig{
			Enabled: true, BaseURL: "http://127.0.0.1:1", Model: "down",
			TimeoutSec: 1, MinConfidence: 0.6, GenerateDoc: true,
			DocDir: docDir, Keywords: DefaultAIKeywords,
		},
	}
	out, _ := yaml.Marshal(&cfg)
	configPath := filepath.Join(tmp, "config.yaml")
	if err := os.WriteFile(configPath, out, 0o644); err != nil {
		t.Fatal(err)
	}

	app, err := newBootstrapTestApp(t, configPath, dbPath)
	if err != nil {
		t.Fatalf("初始化失败: %v", err)
	}
	defer closeBootstrapTestApp(app)

	v := testAIVuln()
	if err := app.db.VulnInformation.Create().
		SetKey(v.UniqueKey).SetTitle(v.Title).SetDescription(v.Description).
		SetSeverity(string(v.Severity)).SetCve(v.CVE).Exec(context.Background()); err != nil {
		t.Fatal(err)
	}

	stats, err := app.RunAIBootstrap(context.Background(), BootstrapOptions{})
	if err != nil {
		t.Fatalf("模型不可用时不应中断: %v", err)
	}
	if stats.DocsGenerated != 1 {
		t.Fatalf("期望降级生成 1 份文档，实际 %d（failed=%d）", stats.DocsGenerated, stats.DocsFailed)
	}
	var source, reviewStatus string
	if err := app.bridge.db.QueryRow(
		`SELECT judgment_source, review_status FROM web_ai_docs WHERE vuln_key=?`, v.UniqueKey).
		Scan(&source, &reviewStatus); err != nil {
		t.Fatal(err)
	}
	if source != "keyword-fallback" || reviewStatus != "pending" {
		t.Fatalf("降级标记异常: source=%s review=%s", source, reviewStatus)
	}
}

// closeBootstrapTestApp 关闭 ent 与 bridge 两个独立连接，避免 Windows 下临时库文件被占用。
func closeBootstrapTestApp(app *WatchVulnApp) {
	if app.bridge != nil && app.bridge.db != nil {
		_ = app.bridge.db.Close()
	}
	if app.db != nil {
		_ = app.db.Close()
	}
}

// grabVulnAlias 简化测试插入数据
type grabVulnAlias struct {
	key, title, desc, severity, cve string
}

// newBootstrapTestApp 构造一个仅用于 bootstrap 测试的 WatchVulnApp（真实 ent + 真实 bridge）。
func newBootstrapTestApp(t *testing.T, configPath, dbPath string) (*WatchVulnApp, error) {
	t.Helper()
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, err
	}
	var cfg WatchVulnAppConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	cfg.Init()

	drvName, connStr, err := cfg.DBConnForEnt()
	if err != nil {
		return nil, err
	}
	drv, err := entSql.Open(drvName, connStr)
	if err != nil {
		return nil, err
	}
	db := drv.DB()
	db.SetMaxOpenConns(1)
	dbClient := ent.NewClient(ent.Driver(drv))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := dbClient.Schema.Create(ctx); err != nil {
		return nil, err
	}

	bridgeDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, err
	}
	if _, err := bridgeDB.Exec(bridgeSchema); err != nil {
		return nil, err
	}
	if err := ensureAIDocReviewColumns(bridgeDB); err != nil {
		return nil, err
	}
	bridge := &Bridge{db: bridgeDB, enabled: true}

	return &WatchVulnApp{
		runtime: appRuntime{config: &cfg},
		db:      dbClient,
		bridge:  bridge,
		log:     golog.Child("[bootstrap-test]"),
	}, nil
}

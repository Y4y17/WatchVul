package ctrl

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kataras/golog"
	"github.com/zema1/watchvuln/grab"
	"gopkg.in/yaml.v3"
)

// TestAILiveIngestIntoDB 用真实 config.yaml + 真实内网模型，跑通完整链路并落库：
//
//	粗筛 → 模型精判 → 六字段文档生成 → 保存 .md → 写入 web_ai_docs → 回读校验
//
// 运行：WV_AI_LIVE=1 go test ./ctrl -run TestAILiveIngestIntoDB -v -count=1
// 可选环境变量：
//
//	WV_CONFIG       配置文件路径（默认 ../config.yaml）
//	WV_LIVE_DB      目标数据库路径（默认从 config.yaml 的 db_conn 解析，相对 cwd）
//	WV_LIVE_VULNKEY 测试漏洞唯一键（默认 CVE-2099-99999_NVD）
func TestAILiveIngestIntoDB(t *testing.T) {
	if os.Getenv("WV_AI_LIVE") != "1" {
		t.Skip("设置 WV_AI_LIVE=1 后才会调用真实模型并写入数据库")
	}

	configPath := os.Getenv("WV_CONFIG")
	if configPath == "" {
		configPath = filepath.Join("..", "config.yaml")
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("读取配置失败 %s: %v", configPath, err)
	}
	var cfg struct {
		DBConn   string         `yaml:"db_conn"`
		AIFilter AIFilterConfig `yaml:"ai_filter"`
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("解析配置失败: %v", err)
	}
	ai := cfg.AIFilter
	if !ai.Enabled || ai.BaseURL == "" {
		t.Fatalf("ai_filter 未启用或未配置 base_url")
	}
	if ai.TimeoutSec <= 0 {
		ai.TimeoutSec = 60
	}
	// 脚本可通过 WV_LIVE_TIMEOUT 临时覆盖本次测试的超时，不改配置文件
	if override := os.Getenv("WV_LIVE_TIMEOUT"); override != "" {
		var seconds int
		if _, err := fmt.Sscanf(override, "%d", &seconds); err == nil && seconds > 0 {
			ai.TimeoutSec = seconds
		}
	}
	if ai.MinConfidence <= 0 {
		ai.MinConfidence = 0.6
	}
	if len(ai.Keywords) == 0 {
		ai.Keywords = DefaultAIKeywords
	}
	if !ai.GenerateDoc {
		t.Fatalf("ai_filter.generate_doc 为 false，无法测试文档生成；请先设为 true")
	}

	// 解析目标数据库路径
	dbPath := os.Getenv("WV_LIVE_DB")
	if dbPath == "" {
		conn := strings.TrimSpace(cfg.DBConn)
		for _, p := range []string{"sqlite3://", "sqlite://"} {
			conn = strings.TrimPrefix(conn, p)
		}
		dbPath = conn
		if dbPath == "" {
			dbPath = "vuln_v3.sqlite3"
		}
		if !filepath.IsAbs(dbPath) {
			dbPath = filepath.Join(filepath.Dir(configPath), dbPath)
		}
	}
	t.Logf("目标数据库: %s", dbPath)

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(bridgeSchema); err != nil {
		t.Fatalf("初始化桥接表失败: %v", err)
	}
	if err := ensureAIDocReviewColumns(db); err != nil {
		t.Fatalf("补齐审核字段失败: %v", err)
	}
	bridge := &Bridge{db: db, enabled: true}

	app := &WatchVulnApp{
		runtime: appRuntime{config: &WatchVulnAppConfig{AIFilter: ai}},
		bridge:  bridge,
		log:     golog.Child("[ai-live-ingest]"),
	}

	vulnKey := os.Getenv("WV_LIVE_VULNKEY")
	if vulnKey == "" {
		vulnKey = "CVE-2099-99999_NVD"
	}
	v := &grab.VulnInfo{
		UniqueKey:   vulnKey,
		Title:       "[AI 联调样例] Dify 工作流 API 远程代码执行漏洞",
		Description: "Dify 是开源 LLM 应用开发平台，其工作流接口在处理用户提供的 Python 代码节点时未做沙箱隔离，攻击者可在服务端执行任意命令，导致主机被完全控制。",
		Severity:    grab.Critical,
		CVE:         "CVE-2099-99999",
		Cpe:         "cpe:2.3:a:dify:dify:1.2.0:*:*:*:*:*:*:*",
		References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2099-99999"},
		Tags:        []string{"AI", "dify", "联调测试"},
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(ai.TimeoutSec)*5*time.Second)
	defer cancel()

	hits := localAIHits(v, ai)
	t.Logf("[1/5] 本地粗筛命中: %v", hits)
	if len(hits) == 0 && !ai.FullScan {
		t.Fatalf("粗筛未命中且未开启 full_scan，样例无法进入模型精判")
	}

	judgment := app.screenAI(ctx, v, hits)
	t.Logf("[2/5] 模型判定: related=%v confidence=%.2f product=%s category=%s source=%s reason=%s",
		judgment.Related, judgment.Confidence, judgment.Product, judgment.Category, judgment.Source, judgment.Reason)
	if !judgment.Related {
		t.Fatalf("样例应判定为 AI 相关，实际为 false（%s）", judgment.Reason)
	}
	if judgment.Source != "model" {
		t.Fatalf("模型可用时应由模型精判，实际 source=%s（可能回退到词典，请检查模型连通性）", judgment.Source)
	}

	doc, err := app.generateAIDoc(ctx, v, judgment)
	if err != nil {
		t.Fatalf("[3/5] 生成文档失败: %v", err)
	}
	markdown := renderAIDocMarkdown(*doc, v, judgment)
	for _, field := range []string{"漏洞名称", "产品信息", "漏洞影响版本", "漏洞详细信息", "漏洞复现 POC", "漏洞修复意见"} {
		if !strings.Contains(markdown, "## "+field) {
			t.Fatalf("文档缺少字段: %s", field)
		}
	}
	t.Logf("[3/5] 六字段文档生成成功: %d 字符", len(markdown))

	docPath := ""
	if ai.DocDir != "" {
		docPath, err = saveAIDocFile(ai.DocDir, v, markdown, doc)
		if err != nil {
			t.Fatalf("[4/5] 保存 .md 文件失败: %v", err)
		}
	}
	t.Logf("[4/5] Markdown 文件: %s", docPath)

	bridge.SaveAIDoc(v.UniqueKey, v.Title, string(v.Severity), v.CVE, judgment, doc, markdown, docPath, ai.Model, "")
	t.Logf("[5/5] 已写入 web_ai_docs")

	var status, syncStatus, docJSON string
	var version int
	if err := db.QueryRow(`SELECT review_status, sync_status, doc_json, doc_version FROM web_ai_docs WHERE vuln_key=?`, vulnKey).
		Scan(&status, &syncStatus, &docJSON, &version); err != nil {
		t.Fatalf("回读落库记录失败: %v", err)
	}
	if status != "pending" || syncStatus != "not_synced" || version < 1 {
		t.Fatalf("落库状态异常: review=%s sync=%s version=%d", status, syncStatus, version)
	}
	if docJSON == "" || !strings.Contains(docJSON, "poc") {
		t.Fatalf("doc_json 异常: %q", docJSON)
	}

	fmt.Println("============================================================")
	fmt.Println(" AI 文档联调成功，已落库并可在 Web「AI 情报」页查看/审核")
	fmt.Printf(" 漏洞键: %s\n", vulnKey)
	fmt.Printf(" 审核状态: %s  同步状态: %s  版本: v%d\n", status, syncStatus, version)
	fmt.Printf(" 文档路径: %s\n", docPath)
	fmt.Println("----- 生成的 Markdown -----")
	fmt.Println(markdown)
	fmt.Println("============================================================")
}

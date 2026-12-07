package ctrl

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kataras/golog"
	"github.com/zema1/watchvuln/ent/vulninformation"
	"gopkg.in/yaml.v3"
)

// TestDeepDocLive 用真实模型 + 真实参考链接，对一条指定漏洞生成深度报告并打印全过程。
//
// 运行：WV_DEEP_LIVE=1 go test ./ctrl -run TestDeepDocLive -v -count=1 -timeout 10m
// 可选：WV_CONFIG、WV_DEEP_VULNKEY（默认 CVE-2026-142159_NVD）、WV_DEEP_DOC_DIR
func TestDeepDocLive(t *testing.T) {
	if os.Getenv("WV_DEEP_LIVE") != "1" {
		t.Skip("设置 WV_DEEP_LIVE=1 后用真实模型验证深度报告")
	}

	configPath := envOr("WV_CONFIG", filepath.Join("..", "config.yaml"))
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg WatchVulnAppConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Init()
	if cfg.AIFilter.BaseURL == "" {
		t.Fatal("未配置 base_url")
	}

	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "vuln.sqlite3")
	copyFile(t, resolveDBPath(cfg.DBConn, configPath), dbPath)
	dbConn := "sqlite3://" + filepath.ToSlash(dbPath)
	cfg.DBConn = dbConn
	docDir := envOr("WV_DEEP_DOC_DIR", filepath.Join(tmp, "ai_docs"))
	_ = os.MkdirAll(docDir, 0o755)
	cfg.AIFilter.DocDir = docDir

	tmpCfg := filepath.Join(tmp, "config.yaml")
	out, _ := yaml.Marshal(&cfg)
	if err := os.WriteFile(tmpCfg, out, 0o644); err != nil {
		t.Fatal(err)
	}
	app, err := newBootstrapTestApp(t, tmpCfg, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer closeBootstrapTestApp(app)

	vulnKey := envOr("WV_DEEP_VULNKEY", "CVE-2026-142159_NVD")
	vi, err := app.db.VulnInformation.Query().Where(vulninformation.Key(vulnKey)).Only(context.Background())
	if err != nil {
		t.Fatalf("查询漏洞 %s 失败: %v", vulnKey, err)
	}
	v := vulnInfoFromEnt(vi)

	line := "============================================================"
	fmt.Println("\n" + line)
	fmt.Println(" 深度漏洞报告真实生成验证")
	fmt.Println(line)
	fmt.Printf(" 漏洞: %s | %s\n", v.UniqueKey, clipText(v.Title, 70))
	fmt.Printf(" 参考链接数: %d\n", len(v.References))
	for _, r := range v.References {
		fmt.Printf("   - %s\n", clipText(r, 120))
	}
	fmt.Println(line)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	// 注入观测钩子打印完整输入输出
	SetAITraceHook(func(ev AIEvent) {
		fmt.Printf("\n[模型 %s] 输入 user 长度=%d 字符\n", ev.Stage, len([]rune(ev.User)))
		if ev.Err != "" {
			fmt.Printf("[模型 %s] 错误: %s\n", ev.Stage, ev.Err)
		} else {
			fmt.Printf("[模型 %s] 输出: %s\n", ev.Stage, clipText(ev.Response, 800))
		}
	})
	defer SetAITraceHook(nil)

	app.log = golog.Child("[deep-live]")
	hits := localAIHits(v, cfg.AIFilter)
	fmt.Printf("\n本地粗筛命中: %v\n", hits)
	judgment := app.screenAI(ctx, v, hits)
	fmt.Printf("模型判定: related=%v confidence=%.2f product=%s category=%s\n",
		judgment.Related, judgment.Confidence, judgment.Product, judgment.Category)
	if !judgment.Related {
		t.Fatal("该漏洞未被判定为 AI 相关，无法演示深度报告")
	}

	// 抓取参考链接
	refs := fetchReferenceTexts(ctx, v.References, cfg.AIFilter, func(f string, a ...any) {
		fmt.Printf("[抓取降级] "+f+"\n", a...)
	})
	fmt.Printf("\n抓取到 %d 个参考链接正文:\n", len(refs))
	for i, r := range refs {
		fmt.Printf("  [%d] %s (%d 字符)\n", i+1, r.Title, len([]rune(r.Text)))
	}

	doc, err := app.generateAIDocWithRefs(ctx, v, judgment, refs)
	if err != nil {
		t.Fatalf("深度文档生成失败: %v", err)
	}
	markdown := renderAIDocMarkdown(*doc, v, judgment)
	docPath, err := saveAIDocFile(docDir, v, markdown, doc)
	if err != nil {
		t.Fatal(err)
	}

	fmt.Println("\n" + line)
	fmt.Printf(" 深度报告已生成: %s\n", docPath)
	fmt.Printf(" POC 是否 AI 生成: %v\n", doc.POCGenerated)
	fmt.Printf(" 深度字段: 成因=%v 攻击路径=%v 影响面=%v 检测=%v refs=%d\n",
		doc.RootCause != "", doc.AttackPath != "", doc.Impact != "", doc.Detection != "", len(doc.RefsUsed))
	fmt.Println(line)
	fmt.Println("----- 完整报告 Markdown -----")
	fmt.Println(markdown)
	fmt.Println(line)

	if !strings.Contains(markdown, "## 技术深度分析") {
		t.Fatal("报告缺少技术深度分析章节")
	}
}

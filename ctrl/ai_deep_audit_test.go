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
	"github.com/zema1/watchvuln/grab"
	"gopkg.in/yaml.v3"
)

// TestDeepDocAudit 批量抽查：对多条漏洞逐条走完整生产路径（粗筛→精判→抓链接→
// 生成深度报告→渲染 Markdown），并自动检查每份报告的深度分析章节是否齐全。
//
// 运行：WV_DEEP_AUDIT=1 go test ./ctrl -run TestDeepDocAudit -v -count=1 -timeout 20m
// 可选环境变量：
//   WV_CONFIG          配置文件路径
//   WV_AUDIT_KEYS      逗号分隔的漏洞 key（默认内置一组粗筛命中的候选）
//   WV_AUDIT_DOC_DIR   Markdown 输出目录（默认 ai_docs_audit）
//   WV_AUDIT_FORCE=1   即使模型判定不相关也强制生成深度报告（用于检查渲染完整性）
func TestDeepDocAudit(t *testing.T) {
	if os.Getenv("WV_DEEP_AUDIT") != "1" {
		t.Skip("设置 WV_DEEP_AUDIT=1 后运行批量深度报告抽查")
	}

	defaultKeys := strings.Join([]string{
		"CVE-2026-142159_NVD",
		"CVE-2026-142323_NVD",
		"CVE-2026-142332_NVD",
		"CVE-2026-142394_NVD",
		"CVE-2026-142524_NVD",
		"CVE-2025-15660_NVD",
	}, ",")
	keysRaw := envOr("WV_AUDIT_KEYS", defaultKeys)
	keys := strings.FieldsFunc(keysRaw, func(r rune) bool { return r == ',' || r == ' ' })
	force := os.Getenv("WV_AUDIT_FORCE") == "1"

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
	cfg.DBConn = "sqlite3://" + filepath.ToSlash(dbPath)
	docDir := envOr("WV_AUDIT_DOC_DIR", filepath.Join("..", "ai_docs_audit"))
	if err := os.MkdirAll(docDir, 0o755); err != nil {
		t.Fatal(err)
	}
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
	app.log = golog.Child("[audit]")

	// 只看事件摘要，不打印完整 prompt（抽查关注报告完整性）
	SetAITraceHook(func(ev AIEvent) {
		if ev.Err != "" {
			fmt.Printf("    [模型 %s] 错误: %s\n", ev.Stage, clipText(ev.Err, 160))
		}
	})
	defer SetAITraceHook(nil)

	sep := "============================================================================"
	fmt.Println("\n" + sep)
	fmt.Println(" 深度漏洞报告批量抽查（逐条走生产路径 + 章节完整性检查）")
	fmt.Printf(" 抽查 %d 条 | 强制生成=%v | 输出目录=%s\n", len(keys), force, docDir)
	fmt.Println(sep)

	type auditResult struct {
		key        string
		related    bool
		method     string // 模型 / 降级模板
		refs       int
		deepFields int    // 四个深度字段中非空的个数
		subSecs    int    // markdown 中深度子章节数
		pocOK      bool
		size       int
		missing    []string
	}
	var results []auditResult

	for _, key := range keys {
		fmt.Printf("\n--- 抽查 %s ---\n", key)
		vi, err := app.db.VulnInformation.Query().Where(vulninformation.Key(key)).Only(context.Background())
		if err != nil {
			fmt.Printf("    [跳过] 库中未找到: %v\n", err)
			results = append(results, auditResult{key: key, missing: []string{"库中未找到"}})
			continue
		}
		v := vulnInfoFromEnt(vi)
		hits := localAIHits(v, cfg.AIFilter)
		fmt.Printf("    粗筛命中词: %v | 参考链接: %d 条\n", hits, len(v.References))

		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
		judgment := app.screenAI(ctx, v, hits)
		fmt.Printf("    精判: related=%v confidence=%.2f product=%s category=%s source=%s\n",
			judgment.Related, judgment.Confidence, judgment.Product, judgment.Category, judgment.Source)
		if !judgment.Related && !force {
			fmt.Printf("    [跳过] 判定非 AI 相关，未生成深度报告\n")
			results = append(results, auditResult{key: key, related: false, missing: []string{"非AI相关(未生成)"}})
			cancel()
			continue
		}

		refs := fetchReferenceTexts(ctx, v.References, cfg.AIFilter, func(f string, a ...any) {
			fmt.Printf("    [抓取降级] "+f+"\n", a...)
		})
		fmt.Printf("    抓到参考正文: %d 条", len(refs))
		for _, r := range refs {
			fmt.Printf(" [%s:%d字]", r.Title, len([]rune(r.Text)))
		}
		fmt.Println()

		doc, err := app.generateAIDocWithRefs(ctx, v, judgment, refs)
		method := "模型"
		if err != nil {
			fmt.Printf("    [降级] 模型生成失败: %v → 使用本地模板\n", err)
			doc = localFallbackDoc(v, judgment, refs...)
			method = "降级模板"
		}
		markdown := renderAIDocMarkdown(*doc, v, judgment)
		docPath, saveErr := saveAIDocFile(docDir, v, markdown, doc)
		if saveErr != nil {
			fmt.Printf("    [错误] 保存失败: %v\n", saveErr)
		} else {
			fmt.Printf("    已保存: %s\n", docPath)
		}

		// ---- 完整性检查 ----
		var missing []string
		baseSecs := []string{"## 漏洞名称", "## 产品信息", "## 漏洞影响版本", "## 漏洞详细信息", "## 漏洞复现 POC", "## 漏洞修复意见"}
		for _, s := range baseSecs {
			if !strings.Contains(markdown, s) {
				missing = append(missing, "缺基础章节:"+s)
			}
		}
		deepFields := 0
		for _, val := range []string{doc.RootCause, doc.AttackPath, doc.Impact, doc.Detection} {
			if strings.TrimSpace(val) != "" {
				deepFields++
			}
		}
		if !strings.Contains(markdown, "## 技术深度分析") {
			missing = append(missing, "缺技术深度分析章节")
		}
		subNames := []string{"### 漏洞成因", "### 攻击路径", "### 影响面", "### 检测与缓解建议"}
		subSecs := 0
		for _, s := range subNames {
			if strings.Contains(markdown, s) {
				subSecs++
			} else {
				missing = append(missing, "缺子章节:"+strings.TrimPrefix(s, "### "))
			}
		}
		// POC 标注一致性：AI 生成时必须有高亮提示 + 元数据来源行
		pocOK := true
		if doc.POCGenerated {
			if !strings.Contains(markdown, "POC 由 AI 基于漏洞信息生成") {
				missing = append(missing, "POC缺高亮提示")
				pocOK = false
			}
			if !strings.Contains(markdown, "POC 来源：⚠️ AI 生成") {
				missing = append(missing, "元数据缺POC来源标注")
				pocOK = false
			}
		}
		fmt.Printf("    深度字段: 成因=%v 攻击路径=%v 影响面=%v 检测=%v | refs_used=%d\n",
			doc.RootCause != "", doc.AttackPath != "", doc.Impact != "", doc.Detection != "", len(doc.RefsUsed))
		fmt.Printf("    POC生成=%v 标注一致=%v | 报告大小=%d字节\n", doc.POCGenerated, pocOK, len(markdown))
		if len(missing) == 0 {
			fmt.Printf("    ✅ 章节完整\n")
		} else {
			fmt.Printf("    ⚠️ 缺失: %s\n", strings.Join(missing, " / "))
		}
		results = append(results, auditResult{
			key: key, related: judgment.Related, method: method, refs: len(refs),
			deepFields: deepFields, subSecs: subSecs, pocOK: pocOK,
			size: len(markdown), missing: missing,
		})
		cancel()
	}

	// ---- 汇总表 ----
	fmt.Println("\n" + sep)
	fmt.Println(" 抽查汇总")
	fmt.Println(sep)
	fmt.Printf(" %-22s %-6s %-8s %-4s %-7s %-6s %-6s %s\n",
		"漏洞Key", "相关", "生成方式", "链接", "深度字段", "子章节", "POC", "结论")
	for _, r := range results {
		conclusion := "✅完整"
		if len(r.missing) > 0 {
			conclusion = "⚠️" + strings.Join(r.missing, ",")
		}
		fmt.Printf(" %-22s %-6v %-8s %-4d %-7d %-6d %-6v %s\n",
			r.key, r.related, r.method, r.refs, r.deepFields, r.subSecs, r.pocOK, conclusion)
	}
	fmt.Println(sep)
}

// TestFallbackDocHasDeepAnalysis 回归测试：模型不可用时降级模板也必须产出完整的
// 深度分析章节，明确标注为本地摘要，且所有内容都来自真实字段（不编造）。
func TestFallbackDocHasDeepAnalysis(t *testing.T) {
	v := &grab.VulnInfo{
		UniqueKey:   "CVE-2099-99999_NVD",
		Title:       "Example Product 1.0 authentication bypass allows unauthorized access because a default empty HMAC key is used",
		CVE:         "CVE-2099-99999",
		Description: "Example Product 1.0 contains an authentication bypass because the signature secret defaults to an empty key. Attackers can forge events to bypass authentication. This allows unauthorized access to the admin panel.",
		Solutions:   "Upgrade to 1.1.",
		Severity:    "HIGH",
	}
	j := AIJudgment{Related: true, Product: "Example Product", Category: "ai-plugin", Source: "keyword-fallback", Confidence: 0.5}
	refs := []RefSnippet{{URL: "https://example.com/advisory", Title: "Advisory", Text: "detail..."}}

	doc := localFallbackDoc(v, j, refs...)
	md := renderAIDocMarkdown(*doc, v, j)

	// 六个基础章节 + 技术深度分析 + 四个子章节 + 参考来源 + 情报元数据
	for _, sec := range []string{
		"## 漏洞名称", "## 产品信息", "## 漏洞影响版本", "## 漏洞详细信息",
		"## 漏洞复现 POC", "## 漏洞修复意见", "## 技术深度分析",
		"### 漏洞成因", "### 攻击路径", "### 影响面", "### 检测与缓解建议",
		"### 参考来源", "## 情报元数据",
	} {
		if !strings.Contains(md, sec) {
			t.Errorf("降级报告缺少章节 %q", sec)
		}
	}
	// 每个深度字段都必须带明确标注，避免被误认为 AI 分析
	for name, val := range map[string]string{
		"成因": doc.RootCause, "攻击路径": doc.AttackPath,
		"影响面": doc.Impact, "检测": doc.Detection,
	} {
		if !strings.Contains(val, "本地降级摘要") || !strings.Contains(val, "未经 AI 分析") {
			t.Errorf("降级字段 %s 缺少降级标注: %q", name, val)
		}
	}
	// 不编造：POC 必须是真实数据（此处无 POC → 固定文案），不是 AI 生成
	if doc.POCGenerated {
		t.Error("降级模板不应声称 POC 由 AI 生成")
	}
	// 参考来源记录真实抓取的链接
	if len(doc.RefsUsed) != 1 || doc.RefsUsed[0] != "https://example.com/advisory" {
		t.Errorf("参考来源未正确记录: %v", doc.RefsUsed)
	}
	// 降级不应产生双句号
	if strings.Contains(doc.Detection, "。。") {
		t.Errorf("检测建议出现双句号: %q", doc.Detection)
	}
}

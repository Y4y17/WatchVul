package ctrl

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zema1/watchvuln/grab"
	"gopkg.in/yaml.v3"
)

// TestDeepDocWithReferences 验证：抓取参考链接正文 → 模型整合深度分析 → POC 标注 → Markdown 渲染。
func TestDeepDocWithReferences(t *testing.T) {
	// 模拟参考链接页面：返回一段含 POC 的分析文（vulncheck 风格）
	refServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<html><head><title>Tianji 认证绕过分析</title></head><body>
<script>var x=1;</script>
<h1>Tianji Authentication Bypass Analysis</h1>
<p>The LEMON_SQUEEZY_SIGNATURE_SECRET defaults to an empty HMAC key, allowing attackers to forge subscription_updated events. Public proof of concept: POST /api/billing/webhook with a forged signature computed using an empty secret to add AI credits to a workspace.</p>
<pre>POST /api/billing/webhook
X-LemonSqueezy-Signature: sha256=FORGED_WITH_EMPTY_KEY
{"event":"subscription_updated","data":{"tier":"enterprise"}}</pre>
<style>.x{}</style>
</body></html>`)
	}))
	defer refServer.Close()

	// 模拟模型：判定结果由测试直接构造，此处只会被调用一次用于文档生成
	modelServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		// 文档生成请求应包含抓取到的参考资料
		if !strings.Contains(string(body), "The LEMON_SQUEEZY_SIGNATURE_SECRET") {
			t.Errorf("模型请求未包含抓取的参考链接正文")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{
				"content": `{"name":"Tianji 认证绕过漏洞","product":"Tianji","affected_version":"2.1.0 及之前","detail":"概述","root_cause":"默认空 HMAC 密钥导致签名可伪造","attack_path":"攻击者构造伪造的订阅事件","impact":"可篡改工作区层级与 AI 积分","detection":"检查签名密钥是否为空；升级官方版本","poc":"> 公开 POC（来源见参考链接）\nPOST /api/billing/webhook 伪造签名","poc_generated":false,"fix":"配置强密钥","refs_used":["` + refServer.URL + `"]}`,
			}}},
		})
	}))
	defer modelServer.Close()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	dbPath := filepath.Join(tmp, "vuln.sqlite3")
	writeTestConfig(t, cfgPath, dbPath, modelServer.URL, filepath.Join(tmp, "docs"), true)
	app, err := newBootstrapTestApp(t, cfgPath, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer closeBootstrapTestApp(app)

	v := &grab.VulnInfo{
		UniqueKey:  "CVE-2026-00001_TEST",
		Title:      "Tianji through 2.1.0 authentication bypass",
		Severity:   grab.Medium,
		CVE:        "CVE-2026-00001",
		References: []string{refServer.URL},
	}

	ctx := context.Background()
	cfg := app.cfg().AIFilter
	refs := fetchReferenceTexts(ctx, v.References, cfg, nil)
	if len(refs) != 1 {
		t.Fatalf("期望抓取到 1 个参考链接，实际 %d", len(refs))
	}
	if !strings.Contains(refs[0].Text, "FORGED_WITH_EMPTY_KEY") {
		t.Fatalf("抓取正文缺少 POC 内容: %s", clipText(refs[0].Text, 200))
	}
	if refs[0].Title != "Tianji 认证绕过分析" {
		t.Fatalf("标题提取失败: %s", refs[0].Title)
	}

	judgment := AIJudgment{Related: true, Product: "Tianji", Confidence: 0.9, Reason: "可接入 AI 能力"}
	doc, err := app.generateAIDocWithRefs(ctx, v, judgment, refs)
	if err != nil {
		t.Fatalf("生成文档失败: %v", err)
	}
	if doc.RootCause == "" || doc.AttackPath == "" || doc.Impact == "" || doc.Detection == "" {
		t.Fatalf("深度分析字段缺失: %+v", doc)
	}
	if doc.POCGenerated {
		t.Fatalf("公开 POC 不应标记为 AI 生成")
	}
	if len(doc.RefsUsed) != 1 {
		t.Fatalf("refs_used 应记录参考链接: %v", doc.RefsUsed)
	}

	md := renderAIDocMarkdown(*doc, v, judgment)
	for _, section := range []string{"## 技术深度分析", "### 漏洞成因", "### 攻击路径", "### 影响面", "### 检测与缓解建议", "### 参考来源"} {
		if !strings.Contains(md, section) {
			t.Fatalf("Markdown 缺少章节 %q", section)
		}
	}
	if !strings.Contains(md, "POC 来源：公开信息") {
		t.Fatalf("Markdown 缺少 POC 来源标注")
	}
}

// TestDeepDocAIGeneratedPOC 验证：无公开 POC 时 AI 生成 POC 会被高亮标注。
func TestDeepDocAIGeneratedPOC(t *testing.T) {
	modelServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		// 模型返回 poc_generated=true 但 POC 文本里没写提示语 → 代码应兜底补上
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{
				"content": `{"name":"Dify RCE","product":"Dify","affected_version":"1.2.0","detail":"概述","root_cause":"代码节点未沙箱","poc":"1. 登录控制台\n2. 新建工作流代码节点\n3. 执行 os.system('id')","poc_generated":true,"fix":"升级到 1.2.1"}`,
			}}},
		})
	}))
	defer modelServer.Close()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	dbPath := filepath.Join(tmp, "vuln.sqlite3")
	writeTestConfig(t, cfgPath, dbPath, modelServer.URL, filepath.Join(tmp, "docs"), false)
	app, err := newBootstrapTestApp(t, cfgPath, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer closeBootstrapTestApp(app)

	v := &grab.VulnInfo{UniqueKey: "CVE-2026-00002_TEST", Title: "Dify RCE", Severity: grab.High, CVE: "CVE-2026-00002"}
	j := AIJudgment{Related: true, Product: "Dify"}
	doc, err := app.generateAIDoc(context.Background(), v, j)
	if err != nil {
		t.Fatal(err)
	}
	if !doc.POCGenerated {
		t.Fatal("poc_generated 应为 true")
	}
	if !strings.Contains(doc.POC, "AI 生成") {
		t.Fatalf("AI 生成 POC 缺少提示语: %s", doc.POC)
	}
	md := renderAIDocMarkdown(*doc, v, j)
	if !strings.Contains(md, "⚠️ **安全提示：以下 POC 由 AI 基于漏洞信息生成") {
		t.Fatal("Markdown 缺少 AI 生成 POC 高亮提示")
	}
	if !strings.Contains(md, "- POC 来源：⚠️ AI 生成") {
		t.Fatal("元数据段缺少 POC 来源标记")
	}
}

// TestRefFetchFallback 验证抓取失败时静默降级，不影响主流程。
func TestRefFetchFallback(t *testing.T) {
	cfg := AIFilterConfig{FetchRefs: boolPtr(true), RefTimeoutSec: 1, MaxRefs: 3}
	refs := fetchReferenceTexts(context.Background(), []string{
		"http://127.0.0.1:1/dead", // 连接拒绝
		"not-a-url",               // 非法 URL，应被过滤
		"ftp://example.com/x",     // 不支持的协议
	}, cfg, nil)
	if len(refs) != 0 {
		t.Fatalf("抓取失败时应返回空，实际 %d 条", len(refs))
	}
}

func boolPtr(b bool) *bool { return &b }

func writeTestConfig(t *testing.T, cfgPath, dbPath, modelURL, docDir string, fetchRefs bool) {
	t.Helper()
	cfg := struct {
		DBConn   string         `yaml:"db_conn"`
		AIFilter AIFilterConfig `yaml:"ai_filter"`
	}{
		DBConn: "sqlite3://" + filepath.ToSlash(dbPath),
		AIFilter: AIFilterConfig{
			Enabled: true, BaseURL: modelURL, Model: "test-model",
			TimeoutSec: 5, MinConfidence: 0.5, GenerateDoc: true,
			DocDir: docDir, Keywords: DefaultAIKeywords,
			FetchRefs: boolPtr(fetchRefs), RefTimeoutSec: 3, MaxRefs: 4,
		},
	}
	out, err := yaml.Marshal(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, out, 0o644); err != nil {
		t.Fatal(err)
	}
}

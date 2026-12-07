package ctrl

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kataras/golog"
	"github.com/zema1/watchvuln/grab"
)

func testAIVuln() *grab.VulnInfo {
	return &grab.VulnInfo{
		UniqueKey:   "CVE-2026-99999_NVD",
		Title:       "Dify 工作流 API 存在远程代码执行漏洞",
		Description: "Dify 是开源 LLM 应用开发平台，其工作流接口在处理用户提供的 Python 代码节点时未做沙箱隔离，攻击者可执行任意命令。",
		Severity:    grab.Critical,
		CVE:         "CVE-2026-99999",
		Cpe:         "cpe:2.3:a:dify:dify:1.2.0:*:*:*:*:*:*:*",
		References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2026-99999"},
		Tags:        []string{"AI", "dify"},
	}
}

func TestLocalAIHits(t *testing.T) {
	v := testAIVuln()
	cfg := AIFilterConfig{Keywords: DefaultAIKeywords}
	hits := localAIHits(v, cfg)
	if len(hits) == 0 {
		t.Fatal("expected keyword hits for Dify vuln")
	}
	joined := strings.Join(hits, ",")
	if !strings.Contains(joined, "dify") && !strings.Contains(joined, " ai ") {
		t.Fatalf("unexpected hits: %v", hits)
	}

	plain := &grab.VulnInfo{Title: "某路由器固件存在拒绝服务漏洞", Description: "影响路由器管理接口"}
	if got := localAIHits(plain, cfg); len(got) != 0 {
		t.Fatalf("expected no hits, got %v", got)
	}
}

func TestExtractJSONObject(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{`{"related":true}`, `{"related":true}`},
		{"```json\n{\"related\": false}\n```", `{"related": false}`},
		{"分析如下：\n{\"a\": 1}\n以上。", `{"a": 1}`},
		{"no json here", ""},
	}
	for _, c := range cases {
		if got := extractJSONObject(c.in); got != c.want {
			t.Fatalf("extractJSONObject(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestDecodeAIJSONObject(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{"plain", `{"name":"Dify RCE","fix":"升级"}`, "Dify RCE"},
		{"escaped object", `{\"name\":\"Dify RCE\",\"fix\":\"升级\"}`, "Dify RCE"},
		{"wrapped string", `"{\"name\":\"Dify RCE\",\"fix\":\"升级\"}"`, "Dify RCE"},
		{"double escaped", `\"{\\\"name\\\":\\\"Dify RCE\\\"}\"`, "Dify RCE"},
		{"fenced", "```json\n{\\\"name\\\":\\\"Dify RCE\\\"}\n```", "Dify RCE"},
		{"raw newline in value", "说明：{\"name\":\"第一行\n第二行\"} 以上", "第一行\n第二行"},
		{"trailing comma", `{"name":"Dify RCE","fix":"升级",}`, "Dify RCE"},
		{"surrounding text", `结果如下：{"name":"Dify RCE"}。以上`, "Dify RCE"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var doc AIDocument
			if err := decodeAIJSONObject(c.raw, &doc); err != nil {
				t.Fatalf("decodeAIJSONObject failed: %v", err)
			}
			if doc.Name != c.want {
				t.Fatalf("name = %q, want %q", doc.Name, c.want)
			}
		})
	}
}

func TestGenerateAIDocWithEscapedJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// 模型把整个 JSON 二次编码成字符串，旧逻辑会报
		// invalid character '\\' looking for beginning of object key string。
		content := `{\"name\":\"Dify RCE\",\"product\":\"Dify\",\"detail\":\"沙箱缺失\",\"poc\":\"暂无公开 POC\",\"fix\":\"升级\"}`
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"content": content}}},
		})
	}))
	defer srv.Close()

	app := &WatchVulnApp{
		runtime: appRuntime{config: &WatchVulnAppConfig{
			AIFilter: AIFilterConfig{Enabled: true, BaseURL: srv.URL, Model: "m", TimeoutSec: 5},
		}},
		log: golog.Child("[ai-test]"),
	}
	doc, err := app.generateAIDoc(context.Background(), testAIVuln(), AIJudgment{Product: "Dify"})
	if err != nil {
		t.Fatalf("escaped JSON should be decoded, got: %v", err)
	}
	if doc.Name != "Dify RCE" || doc.Fix != "升级" {
		t.Fatalf("unexpected doc: %+v", doc)
	}
}

func TestRenderAIDocPushSummary(t *testing.T) {
	doc := &AIDocument{
		Detail:    "工作流代码节点缺少沙箱",
		RootCause: "输入未校验",
		Impact:    "可执行任意命令",
		Fix:       "升级至 1.2.1",
	}
	related := renderAIDocPushSummary(AIJudgment{Related: true}, doc)
	if !strings.Contains(related, "AI 相关漏洞") || !strings.Contains(related, "漏洞概述") ||
		!strings.Contains(related, "工作流代码节点缺少沙箱") {
		t.Fatalf("AI 相关摘要缺少高亮或字段: %s", related)
	}
	plain := renderAIDocPushSummary(AIJudgment{Related: false}, doc)
	if strings.Contains(plain, "AI 相关漏洞") {
		t.Fatalf("非 AI 相关摘要不应高亮: %s", plain)
	}
}

func TestGeneratePushAIDocSync(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		content := `{\"name\":\"Dify RCE\",\"product\":\"Dify\",\"detail\":\"沙箱缺失\",\"poc\":\"暂无公开 POC\",\"fix\":\"升级\"}`
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"content": content}}},
		})
	}))
	defer srv.Close()

	app := &WatchVulnApp{
		runtime: appRuntime{config: &WatchVulnAppConfig{
			AIFilter: AIFilterConfig{Enabled: true, BaseURL: srv.URL, Model: "m", TimeoutSec: 5, GenerateDoc: true},
		}},
		log: golog.Child("[ai-test]"),
	}
	v := testAIVuln()
	v.References = nil
	result := app.generatePushAIDoc(context.Background(), v, AIJudgment{Related: true, Product: "Dify"})
	if result == nil || result.Degraded || result.Doc == nil {
		t.Fatalf("expected non-degraded sync doc, got %+v", result)
	}
	if result.Doc.Name != "Dify RCE" || !strings.Contains(result.Markdown, "沙箱缺失") {
		t.Fatalf("unexpected doc result: %+v", result)
	}
}

func TestAIClientEndpoint(t *testing.T) {
	cases := map[string]string{
		"http://127.0.0.1:8000":     "http://127.0.0.1:8000/v1/chat/completions",
		"http://127.0.0.1:8000/v1":  "http://127.0.0.1:8000/v1/chat/completions",
		"http://127.0.0.1:8000/v1/": "http://127.0.0.1:8000/v1/chat/completions",
		"":                          "",
	}
	for in, want := range cases {
		if got := (&aiClient{baseURL: in}).endpoint(); got != want {
			t.Fatalf("endpoint(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestScreenAIWithMockModel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		if req["model"] != "test-model" {
			t.Errorf("unexpected model %v", req["model"])
		}
		w.Header().Set("Content-Type", "application/json")
		content := "```json\n{\"related\":true,\"confidence\":0.93,\"product\":\"Dify\",\"category\":\"ai-native\",\"reason\":\"Dify 是 LLM 应用平台\"}\n```"
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"content": content}}},
		})
	}))
	defer srv.Close()

	app := &WatchVulnApp{
		runtime: appRuntime{config: &WatchVulnAppConfig{
			AIFilter: AIFilterConfig{
				Enabled: true, BaseURL: srv.URL, Model: "test-model",
				TimeoutSec: 5, MinConfidence: 0.6, Keywords: DefaultAIKeywords,
			},
		}},
		log: golog.Child("[ai-test]"),
	}
	v := testAIVuln()
	j := app.screenAI(context.Background(), v, localAIHits(v, app.cfg().AIFilter))
	if !j.Related || j.Source != "model" || j.Confidence < 0.9 {
		t.Fatalf("unexpected judgment: %+v", j)
	}
	if j.Product != "Dify" {
		t.Fatalf("unexpected product: %s", j.Product)
	}
}

func TestScreenAIFallsBackWhenModelDown(t *testing.T) {
	app := &WatchVulnApp{
		runtime: appRuntime{config: &WatchVulnAppConfig{
			AIFilter: AIFilterConfig{
				Enabled: true, BaseURL: "http://127.0.0.1:1", Model: "x",
				TimeoutSec: 1, MinConfidence: 0.6, Keywords: DefaultAIKeywords,
			},
		}},
		log: golog.Child("[ai-test]"),
	}
	v := testAIVuln()
	j := app.screenAI(context.Background(), v, localAIHits(v, app.cfg().AIFilter))
	if !j.Related || j.Source != "keyword-fallback" {
		t.Fatalf("expected keyword fallback, got %+v", j)
	}
}

func TestGenerateAIDocWithMockModel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), "poc") && !strings.Contains(string(body), "POC") {
			t.Error("document prompt should mention POC rule")
		}
		w.Header().Set("Content-Type", "application/json")
		content := `{"name":"Dify RCE","product":"Dify 1.2.0","affected_version":"1.2.0","detail":"工作流代码节点缺少沙箱","poc":"暂无公开 POC","fix":"升级至 1.2.1"}`
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"content": content}}},
		})
	}))
	defer srv.Close()

	app := &WatchVulnApp{
		runtime: appRuntime{config: &WatchVulnAppConfig{
			AIFilter: AIFilterConfig{Enabled: true, BaseURL: srv.URL, Model: "m", TimeoutSec: 5},
		}},
		log: golog.Child("[ai-test]"),
	}
	doc, err := app.generateAIDoc(context.Background(), testAIVuln(), AIJudgment{Product: "Dify", Reason: "AI 平台"})
	if err != nil {
		t.Fatalf("generate doc failed: %v", err)
	}
	if doc.Name != "Dify RCE" || doc.Fix != "升级至 1.2.1" {
		t.Fatalf("unexpected doc: %+v", doc)
	}
	md := renderAIDocMarkdown(*doc, testAIVuln(), AIJudgment{Product: "Dify", Category: "ai-native", Source: "model", Confidence: 0.9})
	for _, section := range []string{"## 漏洞名称", "## 产品信息", "## 漏洞影响版本", "## 漏洞详细信息", "## 漏洞复现 POC", "## 漏洞修复意见"} {
		if !strings.Contains(md, section) {
			t.Fatalf("missing section %s in markdown", section)
		}
	}
}

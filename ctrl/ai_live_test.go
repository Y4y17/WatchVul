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
	"gopkg.in/yaml.v3"
)

// TestAILiveWithConfiguredModel 使用真实 config.yaml 里的内网模型，跑一次完整的
// 「本地粗筛 → 模型精判 → 六字段文档生成」，不写库、不推送。
// 运行：WV_AI_LIVE=1 go test ./ctrl -run TestAILiveWithConfiguredModel -v -count=1
func TestAILiveWithConfiguredModel(t *testing.T) {
	if os.Getenv("WV_AI_LIVE") != "1" {
		t.Skip("设置 WV_AI_LIVE=1 后才会调用真实模型")
	}

	path := os.Getenv("WV_CONFIG")
	if path == "" {
		path = filepath.Join("..", "config.yaml")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取配置失败 %s: %v", path, err)
	}
	var cfg struct {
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
	if ai.MinConfidence <= 0 {
		ai.MinConfidence = 0.6
	}
	if len(ai.Keywords) == 0 {
		ai.Keywords = DefaultAIKeywords
	}

	app := &WatchVulnApp{
		runtime: appRuntime{config: &WatchVulnAppConfig{AIFilter: ai}},
		log:     golog.Child("[ai-live]"),
	}
	v := testAIVuln()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(ai.TimeoutSec)*4*time.Second)
	defer cancel()

	hits := localAIHits(v, ai)
	t.Logf("本地粗筛命中: %v", hits)
	judgment := app.screenAI(ctx, v, hits)
	t.Logf("模型判定: related=%v confidence=%.2f product=%s category=%s source=%s reason=%s",
		judgment.Related, judgment.Confidence, judgment.Product, judgment.Category, judgment.Source, judgment.Reason)
	if !judgment.Related {
		t.Fatalf("样例 Dify 漏洞应判定为 AI 相关，实际为 false（%s）", judgment.Reason)
	}
	if judgment.Source != "model" {
		t.Fatalf("模型可用时应由模型精判，实际 source=%s", judgment.Source)
	}

	doc, err := app.generateAIDoc(ctx, v, judgment)
	if err != nil {
		t.Fatalf("生成文档失败: %v", err)
	}
	md := renderAIDocMarkdown(*doc, v, judgment)
	for _, field := range []string{"漏洞名称", "产品信息", "漏洞影响版本", "漏洞详细信息", "漏洞复现 POC", "漏洞修复意见"} {
		if !strings.Contains(md, "## "+field) {
			t.Fatalf("文档缺少字段: %s", field)
		}
	}
	if strings.TrimSpace(doc.POC) == "" || strings.Contains(doc.POC, "import os") {
		t.Fatalf("POC 字段异常: %q", doc.POC)
	}
	fmt.Println("----- 生成的 Markdown 预览 -----")
	fmt.Println(md)
	fmt.Println("--------------------------------")
	t.Logf("文档生成成功：%d 字符，模型=%s", len(md), ai.Model)
}

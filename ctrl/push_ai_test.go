package ctrl

import (
	"strings"
	"testing"

	"github.com/kataras/golog"
	"github.com/zema1/watchvuln/grab"
	"github.com/zema1/watchvuln/push"
)

type recordingTextPusher struct {
	title   string
	content string
}

func (p *recordingTextPusher) PushText(string) error { return nil }
func (p *recordingTextPusher) PushMarkdown(title, content string) error {
	p.title, p.content = title, content
	return nil
}

type recordingRawPusher struct {
	message *push.RawMessage
}

func (p *recordingRawPusher) PushRaw(m *push.RawMessage) error {
	p.message = m
	return nil
}

func TestPushVulnIncludesAISummaryAndHighlight(t *testing.T) {
	textPusher := &recordingTextPusher{}
	rawPusher := &recordingRawPusher{}
	app := &WatchVulnApp{
		runtime: appRuntime{
			config:     &WatchVulnAppConfig{},
			textPusher: textPusher,
			rawPusher:  rawPusher,
		},
		bridge: &Bridge{},
		log:    golog.Child("[push-test]"),
	}
	v := testAIVuln()
	doc := &AIDocument{Detail: "工作流代码节点缺少沙箱", Impact: "可执行任意命令"}
	summary := renderAIDocPushSummary(AIJudgment{Related: true}, doc)
	plain := renderAIDocPushSummaryPlain(AIJudgment{Related: true}, doc)

	if err := app.pushVuln(v, summary, plain, true); err != nil {
		t.Fatalf("push failed: %v", err)
	}
	if !strings.HasPrefix(textPusher.title, "🔥 AI相关 · ") {
		t.Fatalf("AI related push title not highlighted: %s", textPusher.title)
	}
	if !strings.Contains(textPusher.content, "AI 相关漏洞") || !strings.Contains(textPusher.content, "工作流代码节点缺少沙箱") {
		t.Fatalf("push content missing AI summary: %s", textPusher.content)
	}
	if rawPusher.message == nil {
		t.Fatal("raw message not pushed")
	}
	rawVuln, ok := rawPusher.message.Content.(*grab.VulnInfo)
	if !ok {
		t.Fatalf("unexpected raw content type %T", rawPusher.message.Content)
	}
	if !strings.Contains(rawVuln.Description, "【AI 情报报告摘要】") || !strings.Contains(rawVuln.Description, "工作流代码节点缺少沙箱") {
		t.Fatalf("raw message missing AI summary: %s", rawVuln.Description)
	}
}

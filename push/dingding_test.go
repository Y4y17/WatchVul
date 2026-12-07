package push

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/zema1/watchvuln/grab"
)

func TestUnescapeMarkdown(t *testing.T) {
	// 模拟 RenderVulnInfo 对描述转义后的产物
	input := "官方发布13.10.1\\_20231115版本，含 \\* 重点 \\[提示\\] 内容"
	got := unescapeMarkdown(input)
	assert.Equal(t, "官方发布13.10.1_20231115版本，含 * 重点 [提示] 内容", got)
}

func TestDingDingMarkdownNotEscaped(t *testing.T) {
	vuln := &grab.VulnInfo{
		Title:       "测试组件 远程代码执行漏洞",
		CVE:         "CVE-2026-1234",
		Severity:    "严重",
		Description: "版本 1.2.3_456 存在 RCE，影响 *nix 平台",
		References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2026-1234"},
	}
	content := unescapeMarkdown(RenderVulnInfo(vuln))
	assert.NotContains(t, content, "\\_")
	assert.NotContains(t, content, "\\*")
	assert.NotContains(t, content, "\\-")
	assert.True(t, strings.Contains(content, "### 📖 漏洞描述"))
	assert.True(t, strings.Contains(content, "🚨 严重漏洞"))
}

func TestSeverityIcon(t *testing.T) {
	assert.Equal(t, "🚨", SeverityIcon(grab.Critical))
	assert.Equal(t, "🔴", SeverityIcon(grab.High))
	assert.Equal(t, "🟠", SeverityIcon(grab.Medium))
	assert.Equal(t, "🟡", SeverityIcon(grab.Low))
}

func TestShortLinkText(t *testing.T) {
	assert.Equal(t, "github.com/mcpjungle", shortLinkText("https://github.com/mcpjungle/MCPJungle"))
	assert.Equal(t, "nvd.nist.gov/vuln", shortLinkText("https://nvd.nist.gov/vuln/detail/CVE-2026-1234"))
	assert.Equal(t, "未知来源", shortLinkText(""))
}

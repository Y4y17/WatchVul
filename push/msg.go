package push

import (
	"net/url"
	"strings"
	"text/template"

	"github.com/zema1/watchvuln/grab"
)

// vulnInfoMsg 漏洞推送卡片模板。
// 仅使用钉钉/企微/飞书/Telegram 都兼容的 Markdown 语法：
// 标题(#)、加粗(**)、列表(-、1.)、引用(>)、链接([text](url))、emoji。
const vulnInfoMsg = `
## {{ sevIcon .Severity }} {{ .Severity }}漏洞

**{{ .Title }}**

- **CVE 编号**：{{ if .CVE }}**{{ .CVE }}**{{ else }}暂无{{ end }}
- **披露日期**：{{ if .Disclosure }}{{ .Disclosure }}{{ else }}暂无{{ end }}
- **漏洞标签**：{{ joinItems .Tags }}
- **推送原因**：{{ joinItems .Reason }}
- **信息来源**：[{{ linkText .From }}]({{ .From }})

{{ if .Description }}### 📖 漏洞描述
{{ .Description }}

{{ end -}}{{ if .Solutions }}### 🛡 修复方案
{{ .Solutions }}

{{ end -}}{{ if .References }}### 🔗 参考链接
{{ range $i, $ref := .References }}{{ inc $i }}. [{{ linkText $ref }}]({{ $ref }})
{{ end }}
{{ end -}}
{{ if .CVE }}### 💻 开源检索
{{ if .GithubSearch }}{{ range $i, $ref := .GithubSearch }}{{ inc $i }}. [{{ linkText $ref }}]({{ $ref }})
{{ end }}
{{ else }}暂未找到
{{ end -}}{{ end -}}
`

const initialMsg = `
数据初始化完成，当前版本 {{ .Version }}， 本地漏洞数量: {{ .VulnCount }}, 检查周期: {{ .Interval }}

成功的数据源:
{{ range .Provider }}- [{{ .DisplayName }}]({{ .Link -}})
{{ end }}

失败的数据源:
{{ if .FailedProvider }}{{ range .FailedProvider }}- [{{ .DisplayName }}]({{ .Link }})
{{ end -}}{{ else}}无{{ end -}}
`

// SeverityIcon 返回漏洞等级对应的醒目 emoji。
// 按国内习惯：红色代表严重/高危，橙色中危，黄色低危。
func SeverityIcon(s grab.SeverityLevel) string {
	switch s {
	case grab.Critical:
		return "🚨"
	case grab.High:
		return "🔴"
	case grab.Medium:
		return "🟠"
	case grab.Low:
		return "🟡"
	default:
		return "⚪"
	}
}

// shortLinkText 把 URL 缩短为「域名 + 一级路径」用于链接展示文字，
// 避免推送里出现一大段生硬的完整 URL。
func shortLinkText(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "未知来源"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		// 不是合法 URL，就只展示前 24 个字符
		r := []rune(raw)
		if len(r) > 24 {
			return string(r[:24]) + "…"
		}
		return raw
	}
	host := strings.TrimPrefix(strings.TrimPrefix(u.Host, "www."), ".")
	if p := strings.Trim(u.Path, "/"); p != "" {
		seg := strings.Split(p, "/")[0]
		r := []rune(seg)
		if len(r) > 20 {
			seg = string(r[:20]) + "…"
		}
		host += "/" + seg
	}
	return host
}

var (
	funcMap = template.FuncMap{
		// The name "inc" is what the function will be called in the template text.
		"inc": func(i int) int {
			return i + 1
		},
		"sevIcon": SeverityIcon,
		"joinItems": func(items []string) string {
			if len(items) == 0 {
				return "暂无"
			}
			return strings.Join(items, " · ")
		},
		"linkText": shortLinkText,
	}

	vulnInfoMsgTpl = template.Must(template.New("markdown").Funcs(funcMap).Parse(vulnInfoMsg))
	initialMsgTpl  = template.Must(template.New("markdown").Funcs(funcMap).Parse(initialMsg))
)

const (
	maxDescriptionLength    = 500
	maxReferenceIndexLength = 8
)

func RenderVulnInfo(v *grab.VulnInfo) string {
	var builder strings.Builder
	runeDescription := []rune(v.Description)
	if len(runeDescription) > maxDescriptionLength {
		v.Description = string(runeDescription[:maxDescriptionLength]) + "..."
	}
	if len(v.References) > maxReferenceIndexLength {
		v.References = v.References[:maxReferenceIndexLength]
	}
	v.Description = escapeMarkdown(v.Description)
	if err := vulnInfoMsgTpl.Execute(&builder, v); err != nil {
		return err.Error()
	}
	return builder.String()
}

func RenderInitialMsg(v *InitialMessage) string {
	var builder strings.Builder
	if err := initialMsgTpl.Execute(&builder, v); err != nil {
		return err.Error()
	}
	return builder.String()
}

type InitialMessage struct {
	Version        string           `json:"version"`
	VulnCount      int              `json:"vuln_count"`
	Interval       string           `json:"interval"`
	Provider       []*grab.Provider `json:"provider"`
	FailedProvider []*grab.Provider `json:"failed_provider"`
}

type TextMessage struct {
	Message string `json:"message"`
}

const (
	RawMessageTypeInitial  = "watchvuln-initial"
	RawMessageTypeText     = "watchvuln-text"
	RawMessageTypeVulnInfo = "watchvuln-vulninfo"
)

type RawMessage struct {
	Content any    `json:"content"`
	Type    string `json:"type"`
}

func NewRawInitialMessage(m *InitialMessage) *RawMessage {
	return &RawMessage{
		Content: m,
		Type:    RawMessageTypeInitial,
	}
}

func NewRawTextMessage(m string) *RawMessage {
	return &RawMessage{
		Content: &TextMessage{Message: m},
		Type:    RawMessageTypeText,
	}
}

func NewRawVulnInfoMessage(m *grab.VulnInfo) *RawMessage {
	return &RawMessage{
		Content: m,
		Type:    RawMessageTypeVulnInfo,
	}
}

// escapeMarkdown escapes the special characters in the markdown text.
// Pushing unclosed markdown tags on some IM platforms may result in formatting errors.
// Telegram push will directly report an send request error.
func escapeMarkdown(text string) string {
	replacer := strings.NewReplacer(
		"_", "\\_",
		"*", "\\*",
		"[", "\\[",
		"]", "\\]",
		"(", "\\(",
		")", "\\)",
		"~", "\\~",
		"`", "\\`",
		">", "\\>",
		"#", "\\#",
		"+", "\\+",
		"-", "\\-",
		"=", "\\=",
		"|", "\\|",
		"{", "\\{",
		"}", "\\}",
		"!", "\\!",
	)
	return replacer.Replace(text)
}

// unescapeMarkdown 还原 escapeMarkdown 产生的转义序列。
// 钉钉的 Markdown 不解析 \* 之类的转义，会原样显示反斜杠，必须先还原。
func unescapeMarkdown(text string) string {
	replacer := strings.NewReplacer(
		"\\_", "_",
		"\\*", "*",
		"\\[", "[",
		"\\]", "]",
		"\\(", "(",
		"\\)", ")",
		"\\~", "~",
		"\\`", "`",
		"\\>", ">",
		"\\#", "#",
		"\\+", "+",
		"\\-", "-",
		"\\=", "=",
		"\\|", "|",
		"\\{", "{",
		"\\}", "}",
		"\\!", "!",
	)
	return replacer.Replace(text)
}

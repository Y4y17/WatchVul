package ctrl

import (
	"context"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// RefSnippet 是从一个参考链接提取出的可用正文。
type RefSnippet struct {
	URL   string `json:"url"`
	Title string `json:"title"`
	Text  string `json:"text"`
}

const (
	maxRefBodyBytes   = 512 * 1024 // 单链接最多读取 512KB，防止异常大页面拖慢/撑爆内存
	maxRefTextRunes   = 2500       // 单链接正文最多保留 2500 字符；过长会撑大 prompt 拖慢模型
	maxTotalRefsRunes = 8000       // 所有链接正文合计上限，控制单次 prompt 在合理范围
)

var (
	// Go 正则不支持反向引用，分别匹配各标签块。
	reScript     = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script>`)
	reStyle      = regexp.MustCompile(`(?is)<style\b[^>]*>.*?</style>`)
	reNoscript   = regexp.MustCompile(`(?is)<noscript\b[^>]*>.*?</noscript>`)
	reSvg        = regexp.MustCompile(`(?is)<svg\b[^>]*>.*?</svg>`)
	reTags       = regexp.MustCompile(`(?s)<[^>]+>`)
	reBlankLines = regexp.MustCompile(`\n{3,}`)
)

// 常见 Web UI 噪音行（GitHub/NVD 等页面的按钮、导航），抓取时直接丢弃。
var refNoiseLines = []string{
	"copy file name", "expand all lines", "collapse file", "original file line number",
	"diff line number", "lines changed", "copy path", "raw", "blame", "go to file",
	"sign in", "sign up", "cookie", "javascript", "you can’t perform", "uh oh",
}

func stripMarkup(s string) string {
	for _, re := range []*regexp.Regexp{reScript, reStyle, reNoscript, reSvg} {
		s = re.ReplaceAllString(s, " ")
	}
	return s
}

// fetchReferenceTexts 抓取并提取参考链接正文，供模型做深度分析。
//
// 设计原则（对应「严格超时 + 降级」的决策）：
//   - 只在 cfg.FetchRefs 打开时抓取；链接为空直接返回 nil。
//   - 每个链接独立 context 超时（cfg.RefTimeoutSec），并发抓取，整体有总超时。
//   - 最多抓 cfg.MaxRefs 个链接；GitHub blob 链接自动转 raw 接口拿源码文本。
//   - 任何失败（网络/HTTP/解析）都静默跳过该链接，绝不让主流程失败。
//   - 返回内容按「文字信息量」排序，优先把 advisory/分析类正文交给模型。
func fetchReferenceTexts(parent context.Context, refs []string, cfg AIFilterConfig, logf func(string, ...any)) []RefSnippet {
	if cfg.FetchRefs != nil && !*cfg.FetchRefs {
		return nil
	}
	if len(refs) == 0 {
		return nil
	}
	timeoutSec := cfg.RefTimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 8
	}
	maxRefs := cfg.MaxRefs
	if maxRefs <= 0 {
		maxRefs = 4
	}

	// 去重 + 过滤非法链接 + 限量
	seen := map[string]bool{}
	candidates := make([]string, 0, maxRefs)
	for _, raw := range refs {
		u := strings.TrimSpace(raw)
		if u == "" || seen[u] {
			continue
		}
		parsed, err := url.Parse(u)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			continue
		}
		seen[u] = true
		candidates = append(candidates, u)
		if len(candidates) >= maxRefs {
			break
		}
	}
	if len(candidates) == 0 {
		return nil
	}

	ctx, cancel := context.WithTimeout(parent, time.Duration(timeoutSec+4)*time.Second)
	defer cancel()

	type result struct {
		snip RefSnippet
	}
	results := make(chan result, len(candidates))
	var wg sync.WaitGroup
	for _, u := range candidates {
		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			linkCtx, linkCancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
			defer linkCancel()
			if snip, err := fetchOneRef(linkCtx, target); err == nil && strings.TrimSpace(snip.Text) != "" {
				results <- result{snip: snip}
			} else if logf != nil && err != nil {
				logf("参考链接抓取失败 %s: %v（已降级跳过）", target, err)
			}
		}(u)
	}
	go func() {
		wg.Wait()
		close(results)
	}()

	var snippets []RefSnippet
	for r := range results {
		snippets = append(snippets, r.snip)
	}
	// 信息量大的排前面：advisory 分析文通常比源码文件更长。
	sort.Slice(snippets, func(i, j int) bool { return len(snippets[i].Text) > len(snippets[j].Text) })

	// 合计截断，避免 prompt 过大
	total := 0
	kept := make([]RefSnippet, 0, len(snippets))
	for _, s := range snippets {
		remain := maxTotalRefsRunes - total
		if remain <= 0 {
			break
		}
		r := []rune(s.Text)
		if len(r) > remain {
			r = r[:remain]
		}
		s.Text = strings.TrimSpace(string(r))
		if s.Text == "" {
			continue
		}
		total += len([]rune(s.Text))
		kept = append(kept, s)
	}
	return kept
}

// fetchOneRef 抓取单个链接并提取纯文本。
// GitHub issue/PR 会先试 .diff 原文；超时或被拒时退回原始 HTML 页面，尽量拿到正文。
func fetchOneRef(ctx context.Context, rawURL string) (RefSnippet, error) {
	target, kind := normalizeRefURL(rawURL)
	if target != rawURL {
		firstCtx := ctx
		cancel := func() {}
		// 给备用链接留出时间：主链接最多用掉剩余时间的一半。
		if deadline, ok := ctx.Deadline(); ok {
			half := time.Until(deadline) / 2
			if half > time.Second {
				firstCtx, cancel = context.WithTimeout(ctx, half)
			}
		}
		snip, err := fetchRefTarget(firstCtx, target, kind, rawURL)
		cancel()
		if err == nil && strings.TrimSpace(snip.Text) != "" {
			return snip, nil
		}
		fallback, fallbackErr := fetchRefTarget(ctx, rawURL, "html", rawURL)
		if fallbackErr == nil && strings.TrimSpace(fallback.Text) != "" {
			return fallback, nil
		}
		if err != nil {
			return RefSnippet{}, err
		}
		return RefSnippet{}, fallbackErr
	}
	return fetchRefTarget(ctx, target, kind, rawURL)
}

// fetchRefTarget 按归一化后的地址抓取并提取正文。
func fetchRefTarget(ctx context.Context, target, kind, displayURL string) (RefSnippet, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return RefSnippet{}, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; WatchVuln/1.0; +ref-analysis)")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,text/plain,application/json;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
	resp, err := refHTTPClient.Do(req)
	if err != nil {
		return RefSnippet{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return RefSnippet{}, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRefBodyBytes))
	if err != nil {
		return RefSnippet{}, err
	}

	snip := RefSnippet{URL: displayURL}
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	if kind == "raw" || strings.Contains(contentType, "text/plain") || strings.Contains(contentType, "json") {
		snip.Text = clipRunes(string(body), maxRefTextRunes)
		snip.Title = "参考原文"
		return snip, nil
	}

	// HTML：去脚本/样式/标签，取可读文本
	text := stripMarkup(string(body))
	text = reTags.ReplaceAllString(text, "\n")
	text = html.UnescapeString(text)
	lines := strings.Split(text, "\n")
	clean := make([]string, 0, len(lines))
	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		lower := strings.ToLower(ln)
		noisy := false
		for _, noise := range refNoiseLines {
			if strings.Contains(lower, noise) {
				noisy = true
				break
			}
		}
		if noisy {
			continue
		}
		// 过滤掉导航/页脚这类极短碎片，保留有信息量的段落
		if len([]rune(ln)) < 12 && len(clean) > 0 {
			continue
		}
		clean = append(clean, ln)
	}
	snip.Text = clipRunes(reBlankLines.ReplaceAllString(strings.Join(clean, "\n"), "\n\n"), maxRefTextRunes)
	if title := extractHTMLTitle(string(body)); title != "" {
		snip.Title = title
	} else {
		snip.Title = "参考页面"
	}
	return snip, nil
}

// normalizeRefURL 把 GitHub blob 链接转成 raw.githubusercontent.com 直链，
// 把 vulncheck/NVD advisory 保持原样（其正文是 HTML，提取后可读）。
func normalizeRefURL(raw string) (string, string) {
	u, err := url.Parse(raw)
	if err != nil {
		return raw, "html"
	}
	// github.com/<owner>/<repo>/blob/<ref>/<path> -> raw.githubusercontent.com/<owner>/<repo>/<ref>/<path>
	if strings.EqualFold(u.Host, "github.com") {
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(parts) >= 4 && parts[2] == "blob" {
			pathParts := append([]string{parts[0], parts[1], parts[3]}, parts[4:]...)
			return "https://raw.githubusercontent.com/" + strings.Join(pathParts, "/"), "raw"
		}
		// GitHub issue / pull 页面用 .diff 拿变更文本，信息密度高
		if len(parts) >= 4 && (parts[2] == "pull" || parts[2] == "issues") {
			return fmt.Sprintf("https://github.com/%s/%s/%s/%s.diff", parts[0], parts[1], parts[2], parts[3]), "raw"
		}
	}
	// github raw 已是纯文本
	if strings.EqualFold(u.Host, "raw.githubusercontent.com") {
		return raw, "raw"
	}
	return raw, "html"
}

var reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func extractHTMLTitle(s string) string {
	m := reTitle.FindStringSubmatch(s)
	if len(m) < 2 {
		return ""
	}
	return clipRunes(strings.TrimSpace(html.UnescapeString(reTags.ReplaceAllString(m[1], ""))), 120)
}

func clipRunes(s string, max int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= max {
		return string(r)
	}
	return string(r[:max]) + "…"
}

// refHTTPClient 使用独立客户端，避免影响模型调用的连接池。
var refHTTPClient = &http.Client{
	Timeout: 12 * time.Second,
	Transport: &http.Transport{
		MaxIdleConns:        20,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
	},
}

// FormatRefsForPrompt 把抓取到的正文格式化成喂给模型的 prompt 段落。
func FormatRefsForPrompt(snippets []RefSnippet) string {
	if len(snippets) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("【参考链接原文（已抓取，可据此整合/分析，但不得捏造未提供的信息）】\n")
	for i, s := range snippets {
		fmt.Fprintf(&b, "--- 参考资料 %d：%s ---\n标题：%s\n来源：%s\n正文：\n%s\n\n",
			i+1, s.Title, s.Title, s.URL, s.Text)
	}
	return strings.TrimSpace(b.String())
}

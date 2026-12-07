package grab

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/imroc/req/v3"
	"github.com/kataras/golog"
	"github.com/zema1/watchvuln/util"
)

// CNVDCrawler 通过「用户真实 Cookie + 加速乐自动求解」的混合方案抓取 CNVD。
//
// 背景：CNVD 的加速乐 WAF 可被确定性求解，但站点服务端会按会话指纹对
// 非浏览器环境强制弹验证码（纯算法方案已被实验证实不可行）。因此本爬虫要求
// 用户在 Web 控制台配置从浏览器复制的真实 Cookie（cnvd_cookie），
// 程序负责：
//  1. 以该 Cookie 作为会话基座，__jsl_clearance_s 过期时自动重算（不影响登录态）；
//  2. 检测验证码 / 风控等 Cookie 失效信号，通过回调触发钉钉通知提醒更换。
const (
	cnvdBase       = "https://www.cnvd.org.cn"
	cnvdPageSize   = 20
	cnvdPageDelay  = 3 * time.Second
	cnvdDetailGap  = 500 * time.Millisecond
	cnvdNotifyCool = 12 * time.Hour // Cookie 失效通知最小间隔，避免刷屏
	// cnvdUserAgent 是 CNVD 全链路固定的 UA。
	// 加速乐 clearance cookie 与 UA 绑定校验：util.NewHttpClient 默认随机 UA，
	// 会导致求解器算出的 cookie 与主客户端 UA 不一致，陷入 521 循环。
	cnvdUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)

var (
	reCNVDID   = regexp.MustCompile(`(?i)CNVD-\d{4}-\d+`)
	reCNVDDate = regexp.MustCompile(`\d{4}-\d{2}-\d{2}`)
	reCNVDCVE  = regexp.MustCompile(`(?i)CVE-\d{4}-\d+`)
)

type CNVDCrawler struct {
	log    *golog.Logger
	client *req.Client
	waf    *JSLWAFSolver
	mu     sync.Mutex

	// onCookieInvalid 在检测到 Cookie 失效时被调用（内部已节流），由 ctrl 层
	// 接入钉钉等推送渠道提醒用户更换 Cookie。
	onCookieInvalid func(reason string)

	lastNotify atomic.Int64 // unix seconds，通知节流
}

func NewCNVDCrawler(cookie string, onCookieInvalid func(reason string)) Grabber {
	c := &CNVDCrawler{
		log:             golog.Child("[cnvd]"),
		onCookieInvalid: onCookieInvalid,
	}
	c.client = c.newClient()
	if err := c.applyUserCookie(c.client, cookie); err != nil {
		c.log.Errorf("invalid cnvd_cookie: %v", err)
	}
	c.waf = NewJSLWAFSolver(c.log, c.client, c.newClient)
	c.waf.Install(c.client)
	return c
}

func (t *CNVDCrawler) ProviderInfo() *Provider {
	return &Provider{
		Name:        "cnvd",
		DisplayName: "CNVD 国家信息安全漏洞共享平台",
		Link:        cnvdBase,
	}
}

func (t *CNVDCrawler) newClient() *req.Client {
	jar, _ := cookiejar.New(nil)
	return util.NewHttpClient().SetCookieJar(jar).
		SetCommonHeader("User-Agent", cnvdUserAgent).
		SetCommonHeader("Referer", cnvdBase+"/")
}

// applyUserCookie 把用户从浏览器复制的 Cookie 串写入 jar。
// 形如 "SESSION=xxx; __jsluid_s=yyy; __jsl_clearance_s=zzz"。
func (t *CNVDCrawler) applyUserCookie(client *req.Client, cookie string) error {
	cookie = strings.TrimSpace(cookie)
	if cookie == "" {
		return fmt.Errorf("cnvd_cookie is empty")
	}
	var cookies []*http.Cookie
	for _, part := range strings.Split(cookie, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		eq := strings.Index(part, "=")
		if eq <= 0 {
			continue
		}
		name := strings.TrimSpace(part[:eq])
		value := strings.TrimSpace(part[eq+1:])
		if name == "" || strings.Contains(name, " ") {
			continue
		}
		cookies = append(cookies, &http.Cookie{Name: name, Value: value, Path: "/"})
	}
	if len(cookies) == 0 {
		return fmt.Errorf("no valid cookie pairs parsed")
	}
	u, _ := url.Parse(cnvdBase + "/")
	if jar := client.GetClient().Jar; jar != nil {
		jar.SetCookies(u, cookies)
	}
	names := make([]string, 0, len(cookies))
	for _, c := range cookies {
		names = append(names, c.Name)
	}
	// 只打 Cookie 名不打值，便于核对配置的是哪一条 Cookie
	t.log.Infof("applied %d user cookies for CNVD: %s", len(cookies), strings.Join(names, ", "))
	return nil
}

// notifyCookieInvalid 检测到失效后经回调通知，12 小时节流。
func (t *CNVDCrawler) notifyCookieInvalid(reason string) {
	now := time.Now().Unix()
	last := t.lastNotify.Load()
	if last > 0 && now-last < int64(cnvdNotifyCool/time.Second) {
		t.log.Warnf("CNVD cookie invalid (notification suppressed): %s", reason)
		return
	}
	if !t.lastNotify.CompareAndSwap(last, now) {
		return
	}
	t.log.Errorf("CNVD cookie invalid: %s", reason)
	if t.onCookieInvalid != nil {
		t.onCookieInvalid(reason)
	}
}

// cnvdClientIP 从「验证码保护」页提取出口 IP（args JSON 的 client 字段），
// 帮助用户定位是哪个 IP 被 CNVD 边缘标记。
var reCnvdClientIP = regexp.MustCompile(`"client":"([^"]+)"`)

func cnvdClientIP(body string) string {
	m := reCnvdClientIP.FindStringSubmatch(body)
	if len(m) != 2 {
		return ""
	}
	return m[1]
}

// cnvdRiskReason 生成给钉钉通知用的失效原因描述。
func cnvdRiskReason(status int, body string) string {
	if ip := cnvdClientIP(body); ip != "" {
		return fmt.Sprintf("出口 IP %s 被 CNVD 边缘要求人工验证码（HTTP %d）", ip, status)
	}
	return fmt.Sprintf("HTTP %d，返回验证码/风控页面", status)
}

// cnvdRiskPage 判断响应体是否为验证码/风控页。
// 为避免漏洞描述里出现「验证码」「forbidden」等词造成误判，
// 只有在页面缺少正常内容标记（列表链接/详情容器）且命中风控关键字时才判定。
func cnvdRiskPage(body string) bool {
	if body == "" {
		return false
	}
	normal := strings.Contains(body, "/flaw/show/") ||
		strings.Contains(body, "blkContainerSblk")
	if normal {
		return false
	}
	lower := strings.ToLower(body)
	for _, m := range []string{"验证码", "安全验证", "访问过于频繁", "访问异常", "captcha", "请登录"} {
		if strings.Contains(lower, strings.ToLower(m)) {
			return true
		}
	}
	return false
}

func (t *CNVDCrawler) GetUpdate(ctx context.Context, pageLimit int) ([]*VulnInfo, error) {
	var results []*VulnInfo
	var lastErr error
	for page := 0; page < pageLimit; page++ {
		select {
		case <-ctx.Done():
			return results, ctx.Err()
		default:
		}
		rows, err := t.parseListPage(ctx, page*cnvdPageSize)
		if err != nil {
			lastErr = err
			break
		}
		if len(rows) == 0 {
			break
		}
		for _, row := range rows {
			vuln := &VulnInfo{
				UniqueKey:  row.ID,
				Title:      row.Title,
				Severity:   row.Severity,
				Disclosure: row.Date,
				From:       cnvdBase + row.Href,
				References: nil,
				Creator:    t,
			}
			// 列表页信息齐全时跳过详情抓取以减少请求量；信息不全才补抓。
			if vuln.Severity == "" || vuln.Disclosure == "" || vuln.Title == "" {
				t.enrichDetail(ctx, vuln)
			}
			if vuln.Severity == "" {
				vuln.Severity = Unknown
			}
			results = append(results, vuln)
			select {
			case <-ctx.Done():
				return results, ctx.Err()
			case <-time.After(cnvdDetailGap):
			}
		}
		if page < pageLimit-1 {
			select {
			case <-ctx.Done():
				return results, ctx.Err()
			case <-time.After(cnvdPageDelay):
			}
		}
	}
	return results, lastErr
}

// cnvdRow 是列表页一行解析出的基础信息。
type cnvdRow struct {
	ID       string
	Title    string
	Href     string
	Severity SeverityLevel
	Date     string
}

// parseListPage 抓取一页漏洞列表。优先解析 tr.current 行
// （列结构：td0 编号链接 / td1 危害等级 / td5 公开日期），
// DOM 改版时回退为「任意含 /flaw/show/ 链接的行」。
func (t *CNVDCrawler) parseListPage(ctx context.Context, offset int) ([]*cnvdRow, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	listURL := fmt.Sprintf("%s/flaw/list.htm?flag=true", cnvdBase)
	resp, err := t.client.R().SetContext(ctx).
		SetFormDataFromValues(url.Values{"max": {"20"}, "offset": {fmt.Sprintf("%d", offset)}}).
		Post(listURL)
	if err != nil {
		return nil, err
	}
	body := resp.String()
	if resp.StatusCode != http.StatusOK {
		if cnvdRiskPage(body) || resp.StatusCode == http.StatusForbidden {
			reason := cnvdRiskReason(resp.StatusCode, body)
			t.notifyCookieInvalid(reason)
			return nil, fmt.Errorf("CNVD cookie 已失效(%s)，请在 Web 控制台更新 cnvd_cookie", reason)
		}
		// 521 等挑战码由 JSL 求解器重试钩子处理；走到这里说明求解失败。
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if cnvdRiskPage(body) {
		reason := cnvdRiskReason(resp.StatusCode, body)
		t.notifyCookieInvalid(reason)
		return nil, fmt.Errorf("CNVD cookie 已失效(%s)，请在 Web 控制台更新 cnvd_cookie", reason)
	}

	doc, err := goquery.NewDocumentFromReader(bytes.NewReader(resp.Bytes()))
	if err != nil {
		return nil, err
	}
	rows := doc.Find("div.blkContainer table tr.current")
	if rows.Length() == 0 {
		rows = doc.Find("table tr.current")
	}
	var found []*cnvdRow
	seen := make(map[string]struct{})
	rows.Each(func(_ int, s *goquery.Selection) {
		row := parseCNVDListRow(s)
		if row == nil || row.ID == "" {
			return
		}
		if _, ok := seen[row.ID]; ok {
			return
		}
		seen[row.ID] = struct{}{}
		found = append(found, row)
	})
	// 回退：DOM 改版后 tr.current 消失时，按链接兜底抓取。
	if len(found) == 0 {
		doc.Find("a[href^='/flaw/show/']").Each(func(_ int, s *goquery.Selection) {
			href, _ := s.Attr("href")
			m := reCNVDID.FindString(href)
			if m == "" {
				return
			}
			id := strings.ToUpper(m)
			if _, ok := seen[id]; ok {
				return
			}
			seen[id] = struct{}{}
			title := strings.TrimSpace(attrOr(s, "title"))
			if title == "" {
				title = strings.TrimSpace(s.Text())
			}
			found = append(found, &cnvdRow{ID: id, Title: title, Href: href})
		})
	}
	if len(found) == 0 {
		// 第一页解析不到任何记录：要么 Cookie 失效被静默风控，要么站点改版。
		if offset == 0 {
			t.log.Errorf("invalid CNVD list response\n%.500s", body)
			return nil, fmt.Errorf("CNVD 列表解析到 0 条记录，Cookie 可能失效或站点改版")
		}
		return nil, nil
	}
	return found, nil
}

// parseCNVDListRow 解析列表页一行。返回 nil 表示该行不是漏洞条目。
func parseCNVDListRow(s *goquery.Selection) *cnvdRow {
	tds := s.Find("td")
	if tds.Length() < 2 {
		return nil
	}
	a := tds.Eq(0).Find("a")
	href, _ := a.Attr("href")
	if !strings.Contains(href, "/flaw/show/") {
		return nil
	}
	m := reCNVDID.FindString(href)
	if m == "" {
		m = reCNVDID.FindString(a.Text())
		if m == "" {
			return nil
		}
	}
	row := &cnvdRow{
		ID:   strings.ToUpper(m),
		Href: href,
	}
	title := strings.TrimSpace(attrOr(a, "title"))
	if title == "" {
		title = strings.TrimSpace(a.Text())
	}
	row.Title = title
	// 危害等级：遍历行内单元格匹配关键字（兼容列序变化）。
	for i := 1; i < tds.Length(); i++ {
		txt := strings.TrimSpace(tds.Eq(i).Text())
		switch {
		case strings.Contains(txt, "超危") || strings.Contains(txt, "严重"):
			row.Severity = Critical
		case strings.Contains(txt, "高危"):
			row.Severity = High
		case strings.Contains(txt, "中危"):
			row.Severity = Medium
		case strings.Contains(txt, "低危"):
			row.Severity = Low
		}
		if row.Severity != "" {
			break
		}
	}
	if dm := reCNVDDate.FindString(s.Text()); dm != "" {
		row.Date = dm
	}
	return row
}

func attrOr(s *goquery.Selection, attr string) string {
	v, _ := s.Attr(attr)
	return v
}

// enrichDetail 抓取详情页补全描述/CVE/等级/日期/参考链接。
func (t *CNVDCrawler) enrichDetail(ctx context.Context, vuln *VulnInfo) {
	t.mu.Lock()
	defer t.mu.Unlock()

	resp, err := t.client.R().SetContext(ctx).Get(vuln.From)
	if err != nil {
		t.log.Warnf("fetch CNVD detail %s failed: %v", vuln.UniqueKey, err)
		return
	}
	if resp.StatusCode != http.StatusOK {
		if cnvdRiskPage(resp.String()) {
			t.notifyCookieInvalid(cnvdRiskReason(resp.StatusCode, resp.String()))
		}
		t.log.Warnf("fetch CNVD detail %s: HTTP %d", vuln.UniqueKey, resp.StatusCode)
		return
	}
	doc, err := goquery.NewDocumentFromReader(bytes.NewReader(resp.Bytes()))
	if err != nil {
		return
	}
	if title := strings.TrimSpace(doc.Find("div.blkContainerSblk h1").First().Text()); title != "" && vuln.Title == "" {
		vuln.Title = title
	}
	doc.Find("div.blkContainerSblk div.tableDiv table tr").Each(func(_ int, s *goquery.Selection) {
		label := strings.TrimSpace(s.Find("td").Eq(0).Text())
		valueSel := s.Find("td").Eq(1)
		value := strings.TrimSpace(valueSel.Text())
		switch label {
		case "CNVD-ID", "漏洞编号":
			if m := reCNVDID.FindString(value); m != "" {
				vuln.UniqueKey = strings.ToUpper(m)
			}
		case "公开日期":
			if dm := reCNVDDate.FindString(value); dm != "" {
				vuln.Disclosure = dm
			}
		case "危害级别":
			switch {
			case strings.Contains(value, "超危") || strings.Contains(value, "严重"):
				vuln.Severity = Critical
			case strings.Contains(value, "高危"):
				vuln.Severity = High
			case strings.Contains(value, "中危"):
				vuln.Severity = Medium
			case strings.Contains(value, "低危"):
				vuln.Severity = Low
			}
		case "CVE编号", "CVE", "关联编号":
			if m := reCNVDCVE.FindString(value); m != "" && vuln.CVE == "" {
				vuln.CVE = strings.ToUpper(m)
			}
		case "影响产品":
			vuln.Cpe = value
		case "漏洞描述":
			vuln.Description = value
		case "漏洞类型":
			if value != "" {
				vuln.Tags = MergeUniqueString(vuln.Tags, []string{value})
			}
		case "参考链接":
			var refs []string
			valueSel.Find("a[href]").Each(func(_ int, a *goquery.Selection) {
				href, _ := a.Attr("href")
				if href != "" {
					refs = append(refs, href)
				}
			})
			if len(refs) == 0 && value != "" {
				for _, line := range strings.Fields(value) {
					if strings.HasPrefix(line, "http") {
						refs = append(refs, line)
					}
				}
			}
			if len(refs) > 0 {
				vuln.References = MergeUniqueString(vuln.References, refs)
			}
		}
	})
}

func (t *CNVDCrawler) IsValuable(info *VulnInfo) bool {
	return info.Severity == High || info.Severity == Critical
}

package grab

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/PuerkitoBio/goquery"
	"github.com/dop251/goja"
	"github.com/dop251/goja_nodejs/eventloop"
	"github.com/imroc/req/v3"
	"github.com/kataras/golog"
	"github.com/pkg/errors"
	"github.com/zema1/watchvuln/util"
)

type SeebugCrawler struct {
	client *req.Client
	log    *golog.Logger
	mu     sync.Mutex
	wafMu  sync.Mutex // 避免并发重试同时重算 cookie，互相覆盖 jar
}

func NewSeebugCrawler() Grabber {
	c := &SeebugCrawler{
		log: golog.Child("[seebug]"),
	}
	c.client = c.newClient()
	c.client.AddCommonRetryCondition(func(resp *req.Response, err error) bool {
		if err != nil {
			return !errors.Is(err, context.Canceled)
		}
		if resp.StatusCode != 200 {
			return true
		}
		return false
	}).AddCommonRetryHook(func(resp *req.Response, err error) {
		if err != nil {
			return
		}
		if resp.StatusCode != 200 {
			c.log.Warnf("computing cloud waf cookie")
			if err := c.wafBypass(resp.Request.Context(), resp.Request.URL.String()); err != nil {
				resp.Err = err
				c.log.Errorf("bypass waf error, %s", err)
			}
		}
	})
	return c
}

func (t *SeebugCrawler) ProviderInfo() *Provider {
	return &Provider{
		Name:        "seebug",
		DisplayName: "Seebug 漏洞平台",
		Link:        "https://www.seebug.org",
	}
}

func (t *SeebugCrawler) GetUpdate(ctx context.Context, pageLimit int) ([]*VulnInfo, error) {
	pageCount, err := t.getPageCount(ctx)
	if err != nil {
		return nil, errors.Wrap(err, "get page count")
	}
	if pageCount == 0 {
		return nil, fmt.Errorf("invalid page count")
	}
	if pageCount > pageLimit {
		pageCount = pageLimit
	}

	var results []*VulnInfo
	for i := 1; i <= pageCount; i++ {
		select {
		case <-ctx.Done():
			return results, ctx.Err()
		default:
		}
		pageResult, err := t.parsePage(ctx, i)
		if err != nil {
			return results, err
		}
		t.log.Debugf("got %d vulns from page %d", len(pageResult), i)
		results = append(results, pageResult...)
	}
	return results, nil
}

var reSeebugPage = regexp.MustCompile(`[?&]page=(\d+)`)

// parseSeebugPageCount 兼容分页 DOM 改版：优先从分页链接的 page=N 取最大值，
// 再退回分页节点的文本数字；在任意链接里兜底查找，避免只认 li 的位置。
func parseSeebugPageCount(doc *goquery.Document) (int, bool) {
	maxPage := 0
	readHref := func(href string) {
		if !strings.Contains(href, "vulnerabilities") {
			return
		}
		m := reSeebugPage.FindStringSubmatch(href)
		if len(m) != 2 {
			return
		}
		if n, err := strconv.Atoi(m[1]); err == nil && n > maxPage {
			maxPage = n
		}
	}
	doc.Find("ul.pagination a[href]").Each(func(_ int, s *goquery.Selection) {
		href, _ := s.Attr("href")
		readHref(href)
	})
	if maxPage == 0 {
		doc.Find("ul.pagination li").Each(func(_ int, s *goquery.Selection) {
			if n, err := strconv.Atoi(strings.TrimSpace(s.Text())); err == nil && n > maxPage {
				maxPage = n
			}
		})
	}
	if maxPage == 0 {
		doc.Find("a[href]").Each(func(_ int, s *goquery.Selection) {
			href, _ := s.Attr("href")
			readHref(href)
		})
	}
	return maxPage, maxPage > 0
}

func (t *SeebugCrawler) getPageCount(ctx context.Context) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var lastErr error
	// 站点的 JS WAF cookie 有概率失效，最多再算一次并重试，避免整个采集周期丢掉该源。
	for attempt := 0; attempt < 2; attempt++ {
		resp, err := t.client.R().SetContext(ctx).Get("https://www.seebug.org/vuldb/vulnerabilities")
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			// 521 是加速乐的 JS 挑战页，直接重算 cookie 后重试。
			if resp.StatusCode == 521 || strings.Contains(resp.String(), "__jsl_clearance") {
				if bypassErr := t.wafBypass(ctx, "https://www.seebug.org/vuldb/vulnerabilities"); bypassErr != nil {
					lastErr = fmt.Errorf("HTTP %d, WAF 绕过失败: %w", resp.StatusCode, bypassErr)
				}
			}
			continue
		}
		doc, err := goquery.NewDocumentFromReader(bytes.NewReader(resp.Bytes()))
		if err != nil {
			lastErr = err
			continue
		}
		if count, ok := parseSeebugPageCount(doc); ok {
			return count, nil
		}
		// 页面正常但分页节点消失（站点改版）：至少抓第一页，不让整个源失败。
		if doc.Find(".sebug-table tbody tr").Length() > 0 {
			t.log.Warnf("pagination node missing, fallback to first page")
			return 1, nil
		}
		lastErr = fmt.Errorf("failed to get pagination node")
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("failed to get page count")
	}
	return 0, lastErr
}

func (t *SeebugCrawler) parsePage(ctx context.Context, page int) ([]*VulnInfo, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	u := fmt.Sprintf("https://www.seebug.org/vuldb/vulnerabilities?page=%d", page)
	resp, err := t.client.R().SetContext(ctx).Get(u)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	doc, err := goquery.NewDocumentFromReader(bytes.NewReader(resp.Bytes()))
	if err != nil {
		return nil, err
	}
	sel := doc.Find(".sebug-table tbody tr")
	count := sel.Length()
	if count == 0 {
		t.log.Errorf("invalid response\n%s", resp.Dump())
		return nil, fmt.Errorf("goquery find zero vulns")
	}

	var vulnInfo []*VulnInfo
	for i := 0; i < count; i++ {
		tds := sel.Eq(i).Find("td")
		if tds.Length() != 6 {
			return nil, fmt.Errorf("tag count does not match")
		}

		idTag := tds.Eq(0).Find("a")
		href, _ := idTag.Attr("href")
		href = strings.TrimSpace(href)
		if href != "" {
			href = "https://www.seebug.org" + href
		}
		uniqueKey := idTag.Text()
		uniqueKey = strings.TrimSpace(uniqueKey)

		disclosure := tds.Eq(1).Text()
		disclosure = strings.TrimSpace(disclosure)

		severityTitle, _ := tds.Eq(2).Find("div").Attr("data-original-title")
		severityTitle = strings.TrimSpace(severityTitle)
		var severity SeverityLevel
		severity = Low
		switch severityTitle {
		case "高危":
			severity = High
		case "中危":
			severity = Medium
		case "低危":
			severity = Low
		}

		title := tds.Eq(3).Text()
		title = strings.TrimSpace(title)

		cveId, _ := tds.Eq(4).Find("i.fa-id-card").Attr("data-original-title")
		cveId = strings.TrimSpace(cveId)
		if strings.Contains(cveId, "、") {
			cveId = strings.Split(cveId, "、")[0]
		}
		if !cveIDRegexp.MatchString(cveId) {
			cveId = ""
		}

		var tags []string
		tag, _ := tds.Eq(4).Find("i.fa-file-text-o").Attr("data-original-title")
		tag = strings.TrimSpace(tag)
		if tag == "有详情" {
			tags = append(tags, "有详情")
		}

		vulnInfo = append(vulnInfo, &VulnInfo{
			UniqueKey:   uniqueKey,
			Title:       title,
			Description: "",
			Severity:    severity,
			CVE:         cveId,
			Disclosure:  disclosure,
			References:  nil,
			Tags:        tags,
			Solutions:   "",
			From:        href,
			Creator:     t,
		})
	}
	return vulnInfo, nil
}

func (t *SeebugCrawler) IsValuable(info *VulnInfo) bool {
	return info.Severity == High || info.Severity == Critical
}

func (t *SeebugCrawler) newClient() *req.Client {
	jar, _ := cookiejar.New(nil)
	client := util.NewHttpClient().
		SetCookieJar(jar).
		SetCommonHeader("Referer", "https://www.seebug.org/")
	return client
}

var scriptRegexp = regexp.MustCompile(`(?m)<script>(.*?)</script>`)

// 如果知道创宇的工作人员对此不满，请提 issue 或直接微信联系我把这个数据源删除
// 本项目仅获取正常的公开数据，没有恶意抓取行为
// wafBypass 针对具体失败页面求解 JS cookie（挑战脚本与路径绑定，不能统一用首页）。
func (t *SeebugCrawler) wafBypass(ctx context.Context, pageURL string) error {
	t.wafMu.Lock()
	defer t.wafMu.Unlock()

	u, _ := url.Parse(pageURL)
	jar, _ := cookiejar.New(nil)
	// 复用主客户端的有效 cookie（如 __jsluid_s），但丢弃已失效的 clearance cookie，
	// 否则重算出的 clearance 与服务端会话不匹配，会一直返回 521。
	if oldJar := t.client.GetClient().Jar; oldJar != nil {
		seed := make([]*http.Cookie, 0)
		for _, c := range oldJar.Cookies(u) {
			if !strings.Contains(c.Name, "jsl_clearance") {
				seed = append(seed, c)
			}
		}
		jar.SetCookies(u, seed)
	}
	client := t.newClient().SetCookieJar(jar)

	getScriptContent := func() (*req.Response, string, error) {
		resp, err := client.NewRequest().SetContext(ctx).Get(pageURL)
		if err != nil {
			return nil, "", err
		}
		// get scripts content
		matches := scriptRegexp.FindStringSubmatch(resp.String())
		if len(matches) != 2 {
			return nil, "", fmt.Errorf("invalid response, %s", resp.String())
		}
		return resp, matches[1], nil
	}

	window := map[string]interface{}{
		"navigator": map[string]interface{}{
			"userAgent": client.Headers.Get("User-Agent"),
		},
	}
	document := map[string]interface{}{
		"cookie": "",
	}
	location := map[string]interface{}{}

	loop := eventloop.NewEventLoop()
	defer loop.StopNoWait()
	go func() {
		<-ctx.Done()
		loop.StopNoWait()
	}()

	loop.Run(func(vm *goja.Runtime) {
		globals := vm.GlobalObject()
		_ = globals.Set("window", window)
		_ = globals.Set("document", document)
		_ = globals.Set("location", location)
	})
	_, scripts, err := getScriptContent()
	if err != nil {
		return err
	}
	loop.Run(func(runtime *goja.Runtime) {
		_, err = runtime.RunScript("waf1.js", scripts)
		if err != nil {
			t.log.Error(err)
		}
	})
	if err != nil {
		return err
	}

	// got computed cookie, like __jsl_clearance_s=1682243210.209|-1|rH5ImJeO2qt0QSZPgIZw4vndVsw%3D;max-age=3600;path=/
	// insert to cookiejar
	cookies, err := t.getCookieFromDocument(document)
	if err != nil {
		return err
	}
	jar.SetCookies(u, cookies)

	// resend request, get the second script
	_, scripts, err = getScriptContent()
	if err != nil {
		// 若第二次请求已经正常（没有挑战脚本），复用已算出的 cookie 即可。
		if len(jar.Cookies(u)) > 0 {
			t.client.SetCookieJar(jar)
			return nil
		}
		return err
	}
	cookieStr := ""
	for _, cookie := range jar.Cookies(u) {
		cookieStr += fmt.Sprintf("%s=%s; ", cookie.Name, cookie.Value)
	}
	document["cookie"] = cookieStr

	loop.Run(func(runtime *goja.Runtime) {
		_, err = runtime.RunScript("waf2.js", scripts)
		if err != nil {
			t.log.Error(err)
		}
	})
	if err != nil {
		return err
	}

	cookies, err = t.getCookieFromDocument(document)
	if err != nil {
		return err
	}
	jar.SetCookies(u, cookies)
	t.client.SetCookieJar(jar)
	return ctx.Err()
}

func (t *SeebugCrawler) getCookieFromDocument(doc map[string]interface{}) ([]*http.Cookie, error) {
	cookieStr, ok := doc["cookie"].(string)
	if !ok {
		return nil, fmt.Errorf("invalid cookie value, %+v", doc)
	}
	cookieHelper := &http.Response{
		Header: map[string][]string{"Set-Cookie": {cookieStr}},
	}
	cookies := cookieHelper.Cookies()
	return cookies, nil
}

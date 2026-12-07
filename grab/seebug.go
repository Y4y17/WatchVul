package grab

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/PuerkitoBio/goquery"
	"github.com/imroc/req/v3"
	"github.com/kataras/golog"
	"github.com/pkg/errors"
	"github.com/zema1/watchvuln/util"
)

type SeebugCrawler struct {
	client *req.Client
	log    *golog.Logger
	mu     sync.Mutex
	waf    *JSLWAFSolver
}

func NewSeebugCrawler() Grabber {
	c := &SeebugCrawler{
		log: golog.Child("[seebug]"),
	}
	c.client = c.newClient()
	c.waf = NewJSLWAFSolver(c.log, c.client, c.newClient)
	c.waf.Install(c.client)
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
				if bypassErr := t.waf.Solve(ctx, "https://www.seebug.org/vuldb/vulnerabilities"); bypassErr != nil {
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

package grab

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/kataras/golog"
)

func goqueryDoc(t *testing.T, html string) *goquery.Document {
	t.Helper()
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	if err != nil {
		t.Fatalf("parse html: %v", err)
	}
	return doc
}

func testLogger() *golog.Logger {
	return golog.Default
}

func stringToURL(raw string) (*url.URL, error) {
	return url.Parse(raw)
}

// 列表页行结构参考 CNVD 真实 DOM（tr.current，td0 编号链接 / td1 危害等级 / td5 公开日期）。
const cnvdListHTML = `
<html><body>
<div class="mw Main clearfix">
  <div class="blkContainer">
    <div>
      <div class="blkContainerSblkTitle"><h1>漏洞列表</h1></div>
      <div>
        <table width="100%" border="0" cellspacing="0" cellpadding="0">
          <tr class="head"><td>漏洞编号</td><td>危害等级</td><td></td><td></td><td></td><td>公开日期</td></tr>
          <tr class="current">
            <td><a href="/flaw/show/CNVD-2026-40001" target="_blank" title="Apache Seata 代码执行漏洞">CNVD-2026-40001</a></td>
            <td>高危</td>
            <td></td><td></td><td></td>
            <td>2026-12-01</td>
          </tr>
          <tr class="current">
            <td><a href="/flaw/show/CNVD-2026-40002" target="_blank" title="某系统验证码绕过漏洞">CNVD-2026-40002</a></td>
            <td>中危</td>
            <td></td><td></td><td></td>
            <td>2026-12-01</td>
          </tr>
          <tr class="current">
            <td><a href="/flaw/show/CNVD-2026-40003" target="_blank">CNVD-2026-40003</a></td>
            <td>低危</td>
            <td></td><td></td><td></td>
            <td>2026-11-30</td>
          </tr>
        </table>
      </div>
    </div>
  </div>
</div>
</body></html>
`

// 详情页结构参考 CNVD gg_detail 表格（td0 标签 / td1 值）。
const cnvdDetailHTML = `
<html><body>
<div class="mw Main clearfix">
  <div class="blkContainer">
    <div class="blkContainerPblk">
      <div class="blkContainerSblk">
        <h1>Apache Seata 代码执行漏洞</h1>
        <div class="blkContainerSblkCon clearfix">
          <div class="tableDiv">
            <table class="gg_detail" width="100%">
              <tr><td>CNVD-ID</td><td>CNVD-2026-40001</td></tr>
              <tr><td>公开日期</td><td>2026-12-01</td></tr>
              <tr><td>危害级别</td><td>高 (High)</td></tr>
              <tr><td>CVE编号</td><td>CVE-2026-12345</td></tr>
              <tr><td>影响产品</td><td>Apache Seata &lt;= 2.3.0</td></tr>
              <tr><td>漏洞类型</td><td>代码执行</td></tr>
              <tr><td>漏洞描述</td><td>Apache Seata 存在代码执行漏洞，攻击者可利用该漏洞执行任意代码。</td></tr>
              <tr><td>参考链接</td><td><a href="https://www.example.com/advisory">https://www.example.com/advisory</a></td></tr>
            </table>
          </div>
        </div>
      </div>
    </div>
  </div>
</div>
</body></html>
`

func TestParseCNVDListRow(t *testing.T) {
	doc := goqueryDoc(t, cnvdListHTML)
	rows := doc.Find("div.blkContainer table tr.current")
	if rows.Length() != 3 {
		t.Fatalf("expected 3 rows, got %d", rows.Length())
	}

	first := parseCNVDListRow(rows.Eq(0))
	if first == nil {
		t.Fatal("first row should parse")
	}
	if first.ID != "CNVD-2026-40001" {
		t.Fatalf("id = %s", first.ID)
	}
	if first.Title != "Apache Seata 代码执行漏洞" {
		t.Fatalf("title = %s", first.Title)
	}
	if first.Severity != High {
		t.Fatalf("severity = %s", first.Severity)
	}
	if first.Date != "2026-12-01" {
		t.Fatalf("date = %s", first.Date)
	}
	if first.Href != "/flaw/show/CNVD-2026-40001" {
		t.Fatalf("href = %s", first.Href)
	}

	second := parseCNVDListRow(rows.Eq(1))
	if second == nil || second.Severity != Medium || second.ID != "CNVD-2026-40002" {
		t.Fatalf("second row = %+v", second)
	}
	// 标题含「验证码」的漏洞不能把列表页误判成风控页
	if cnvdRiskPage(cnvdListHTML) {
		t.Fatal("normal list page must not be detected as risk page")
	}

	third := parseCNVDListRow(rows.Eq(2))
	if third == nil || third.Severity != Low || third.Title != "CNVD-2026-40003" {
		t.Fatalf("third row = %+v", third)
	}
}

func TestParseCNVDListRowFallbackNoTitleAttr(t *testing.T) {
	html := `<table><tr class="current">
		<td><a href="/flaw/show/CNVD-2026-40999">CNVD-2026-40999</a></td>
		<td>超危</td><td>2026-12-05</td></tr></table>`
	doc := goqueryDoc(t, html)
	row := parseCNVDListRow(doc.Find("tr.current").Eq(0))
	if row == nil {
		t.Fatal("row should parse")
	}
	if row.Severity != Critical {
		t.Fatalf("severity = %s", row.Severity)
	}
	if row.Date != "2026-12-05" {
		t.Fatalf("date = %s", row.Date)
	}
}

func TestCNVDRiskPage(t *testing.T) {
	captcha := `<html><body><div class="safe-verify">安全验证</div>请输入验证码</body></html>`
	if !cnvdRiskPage(captcha) {
		t.Fatal("captcha page should be detected")
	}
	if cnvdRiskPage("") {
		t.Fatal("empty body should not be detected")
	}
	// 描述里出现「验证码」但包含正常内容标记的页面不算风控页
	desc := `<div class="blkContainerSblk"><h1>某系统验证码逻辑缺陷</h1><a href="/flaw/show/CNVD-2026-40002">链接</a></div>`
	if cnvdRiskPage(desc) {
		t.Fatal("normal detail page must not be detected as risk page")
	}
	// 知道创宇「验证码保护」页：能提取出口 IP
	realCaptcha := `<title>本站开启了验证码保护</title><img id="cap-img" src=""><script>var args = {"server":"f3cd24f","time":"2026-12-07 16:04:33","client":"219.142.137.187"};</script>`
	if !cnvdRiskPage(realCaptcha) {
		t.Fatal("yunaq captcha page should be detected")
	}
	if ip := cnvdClientIP(realCaptcha); ip != "219.142.137.187" {
		t.Fatalf("client ip = %s", ip)
	}
	if reason := cnvdRiskReason(521, realCaptcha); !strings.Contains(reason, "219.142.137.187") || !strings.Contains(reason, "521") {
		t.Fatalf("risk reason = %s", reason)
	}
}

func TestApplyUserCookie(t *testing.T) {
	c := &CNVDCrawler{log: testLogger()}
	client := c.newClient()
	err := c.applyUserCookie(client, "SESSION=abc123; __jsluid_s=xyz; bad-part; =v; a b=1; __jsl_clearance_s=1750000.1|-1|token")
	if err != nil {
		t.Fatalf("applyUserCookie: %v", err)
	}
	u, _ := stringToURL("https://www.cnvd.org.cn/flaw/list")
	cookies := client.GetClient().Jar.Cookies(u)
	names := map[string]string{}
	for _, ck := range cookies {
		names[ck.Name] = ck.Value
	}
	if names["SESSION"] != "abc123" {
		t.Fatalf("SESSION = %q", names["SESSION"])
	}
	if names["__jsluid_s"] != "xyz" {
		t.Fatalf("__jsluid_s = %q", names["__jsluid_s"])
	}
	if names["__jsl_clearance_s"] != "1750000.1|-1|token" {
		t.Fatalf("__jsl_clearance_s = %q", names["__jsl_clearance_s"])
	}

	if err := c.applyUserCookie(client, ""); err == nil {
		t.Fatal("empty cookie should fail")
	}
	if err := c.applyUserCookie(client, ";;;"); err == nil {
		t.Fatal("invalid cookie should fail")
	}
}

func TestNotifyCookieInvalidThrottle(t *testing.T) {
	c := &CNVDCrawler{log: testLogger()}
	calls := 0
	c.onCookieInvalid = func(reason string) { calls++ }
	c.notifyCookieInvalid("test")
	c.notifyCookieInvalid("test2")
	if calls != 1 {
		t.Fatalf("expected 1 notification, got %d", calls)
	}
	// 模拟 12 小时前已通知过
	c.lastNotify.Store(time.Now().Add(-cnvdNotifyCool - time.Minute).Unix())
	c.notifyCookieInvalid("test3")
	if calls != 2 {
		t.Fatalf("expected 2 notifications after cooldown, got %d", calls)
	}
}

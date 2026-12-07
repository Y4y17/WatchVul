package grab

import (
	"bytes"
	"context"
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/imroc/req/v3"
	"github.com/kataras/golog"

	"github.com/zema1/watchvuln/util"
)

type VenustechCrawler struct {
	client *req.Client
	log    *golog.Logger
}

func (v *VenustechCrawler) ProviderInfo() *Provider {
	return &Provider{
		Name:        "venustech",
		DisplayName: "启明星辰漏洞通告",
		Link:        "https://www.venustech.com.cn/new_type/aqtg/",
	}
}

func (v *VenustechCrawler) IsValuable(info *VulnInfo) bool {
	return info.Severity == High || info.Severity == Critical
}

func (v *VenustechCrawler) GetUpdate(ctx context.Context, pageLimit int) ([]*VulnInfo, error) {
	var results []*VulnInfo

	for i := 1; i <= pageLimit; i++ {
		select {
		case <-ctx.Done():
			return results, ctx.Err()
		default:
		}

		pageResult, err := v.parsePage(ctx, i)
		if err != nil {
			return results, err
		}
		v.log.Debugf("got %d vulns from page %d", len(pageResult), i)
		results = append(results, pageResult...)
	}

	return results, nil
}

func (v *VenustechCrawler) parsePage(ctx context.Context, page int) ([]*VulnInfo, error) {
	rawURL := "https://www.venustech.com.cn/new_type/aqtg/"
	if page > 1 {
		rawURL = fmt.Sprintf("%sindex_%d.html", rawURL, page)
	}

	resp, err := v.client.R().SetContext(ctx).Get(rawURL)
	if err != nil {
		return nil, err
	}

	doc, err := goquery.NewDocumentFromReader(bytes.NewReader(resp.Bytes()))
	if err != nil {
		return nil, err
	}

	itemsSel := doc.Find("body > div > div.wrapper.clearfloat > div.right.main-content > div > div.main-inner-bt > ul > li > a")
	itemsCnt := itemsSel.Length()
	if itemsCnt == 0 {
		v.log.Errorf("invalid response is \n%s", resp.Dump())
		return nil, fmt.Errorf("goquery find zero vulns")
	}

	results := make([]*VulnInfo, 0, itemsCnt)
	itemsSel.Each(func(i int, s *goquery.Selection) {
		// 微软月度、Oracle 季度补丁日漏洞通告不抓取
		if strings.Contains(s.Text(), "多个安全漏洞") {
			return
		}

		if href, ok := s.Attr("href"); ok {
			vulnURL := "https://www.venustech.com.cn" + href
			vulnInfo, err := v.parseSingle(ctx, vulnURL)
			if err != nil {
				v.log.Errorf("%s %s", err, vulnURL)
				return
			}
			results = append(results, vulnInfo)
		} else {
			v.log.Errorf("failed to get href")
		}
	})

	return results, nil
}

// venustechCVERegexp matches a CVE id like "CVE-2026-132165" anywhere in text.
var venustechCVERegexp = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

func (v *VenustechCrawler) parseSingle(ctx context.Context, vulnURL string) (*VulnInfo, error) {
	v.log.Debugf("parsing vuln %s", vulnURL)
	resp, err := v.client.R().SetContext(ctx).Get(vulnURL)
	if err != nil {
		return nil, err
	}

	doc, err := goquery.NewDocumentFromReader(bytes.NewReader(resp.Bytes()))
	if err != nil {
		return nil, err
	}
	// new page layout, the vuln detail now lives inside div.news-content.ctn
	contentSel := doc.Find("div.news-content.ctn")
	if contentSel.Length() == 0 {
		// fallback to the dated structure
		contentSel = doc.Find("body > div > div.wrapper.clearfloat > div.right.main-content > div > div > div.news-content.ctn")
	}
	if contentSel.Length() == 0 {
		return nil, fmt.Errorf("invald vuln page")
	}

	var vulnInfo VulnInfo

	// title & CVE
	titleSel := contentSel.Find("h3.news-title")
	if titleSel.Length() != 0 {
		vulnInfo.Title = strings.TrimSpace(strings.TrimPrefix(titleSel.First().Text(), "【漏洞通告】"))
	} else if t := strings.TrimSpace(contentSel.Find("h3").First().Text()); t != "" {
		vulnInfo.Title = strings.TrimPrefix(t, "【漏洞通告】")
	}
	if vulnInfo.Title == "" {
		return nil, fmt.Errorf("invald vuln page, no title")
	}
	if m := venustechCVERegexp.FindString(vulnInfo.Title); m != "" {
		vulnInfo.CVE = m
	} else if m := venustechCVERegexp.FindString(resp.String()); m != "" {
		// fallback: grab from raw body when not present in title
		vulnInfo.CVE = m
	}

	// publish time
	timeSel := contentSel.Find("span.news-time")
	if timeSel.Length() != 0 {
		disclosure := strings.TrimSpace(timeSel.First().Text())
		if _, err := time.Parse("2006-01-02", disclosure); err == nil {
			vulnInfo.Disclosure = disclosure
		}
	}

	// description: the whole news_text block
	if textSel := contentSel.Find("div.news_text"); textSel.Length() != 0 {
		vulnInfo.Description = strings.TrimSpace(textSel.First().Text())
	} else {
		vulnInfo.Description = strings.TrimSpace(contentSel.Text())
	}

	// references: paragraph texts under news_text that start with http, only after a block containing "参考链接"
	newsText := contentSel.Find("div.news_text")
	collect := false
	seen := make(map[string]struct{})
	newsText.Find("p").Each(func(i int, s *goquery.Selection) {
		text := strings.TrimSpace(s.Text())
		if strings.Contains(text, "参考链接") {
			collect = true
			return
		}
		if !collect {
			return
		}
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || (!strings.HasPrefix(line, "http://") && !strings.HasPrefix(line, "https://")) {
				continue
			}
			if _, ok := seen[line]; ok {
				continue
			}
			seen[line] = struct{}{}
			vulnInfo.References = append(vulnInfo.References, line)
		}
	})

	// the new page drops the risk level field, these advisories are all important
	// bullets, default them to High so the IsValuable filter still pushes them.
	vulnInfo.Severity = High

	// use the file name as UniqueKey
	filename := path.Base(resp.Request.URL.Path)
	ext := path.Ext(filename)
	vulnInfo.UniqueKey = strings.TrimSuffix(filename, ext) + "_venustech"
	vulnInfo.From = vulnURL
	vulnInfo.Creator = v
	return &vulnInfo, nil
}

func NewVenustechCrawler() Grabber {
	client := util.NewHttpClient()

	return &VenustechCrawler{
		client: client,
		log:    golog.Child("[venustech]"),
	}
}

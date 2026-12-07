package grab

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/imroc/req/v3"
	"github.com/kataras/golog"
	"github.com/pkg/errors"
	"github.com/zema1/watchvuln/util"
)

const (
	// NVDCVEAPI is the base url of NVD CVE API v2.
	NVDCVEAPI = "https://services.nvd.nist.gov/rest/json/cves/2.0"

	// NVDResultsPerPage the max page size NVD API accepts.
	NVDResultsPerPage = 2000

	// NVDWatchWindowDays how many days of published vulns we look back each tick.
	NVDWatchWindowDays = 7
)

// nvdSeverityLevels is obsolete: the crawler now pulls every CVE in the watch
// window regardless of severity (including LOW and unrated ones), so the
// collection is complete. Severity is derived per-CVE from its own CVSS
// metrics instead of being used as an API query filter.
// 推送规则不变：IsValuable 仍只放行 medium 及以上，低危/未评级仅入库展示。

// NVDCrawler fetches CVE records from the NVD CVE API.
// It returns ALL CVEs published within the recent NVDWatchWindowDays,
// including LOW and unrated ones (collection is complete).
// Push rules are unchanged: IsValuable still gates pushing to >= medium.
type NVDCrawler struct {
	client *req.Client
	log    *golog.Logger
}

func NewNVDCrawler() Grabber {
	client := util.NewHttpClient()
	client.SetCommonHeader("Accept", "application/json")
	client.SetCommonHeader("Referer", "https://nvd.nist.gov/")
	// NVD is slow and rate-limits aggressive retries. Give each request more
	// headroom and avoid a retry storm (default client retries 3 times / 5s apart).
	client.SetTimeout(20 * time.Second)
	client.SetCommonRetryCount(1)

	return &NVDCrawler{
		log:    golog.Child("[nvd]"),
		client: client,
	}
}

func (c *NVDCrawler) ProviderInfo() *Provider {
	return &Provider{
		Name:        "nvd",
		DisplayName: "NVD - National Vulnerability Database",
		Link:        "https://nvd.nist.gov/vuln/search/results?form_type=Advanced&results_type=overview",
	}
}

func (c *NVDCrawler) GetUpdate(ctx context.Context, pageLimit int) ([]*VulnInfo, error) {
	// A single unfiltered query covers the whole watch window; give enough
	// headroom so a slow NVD response does not blow the whole tick's deadline.
	ctx, cancel := context.WithTimeout(ctx, 150*time.Second)
	defer cancel()

	now := time.Now()
	pubStart := now.AddDate(0, 0, -NVDWatchWindowDays).Format("2006-01-02T15:04:05.000")
	pubEnd := now.Format("2006-01-02T15:04:05.000")

	results, err := c.fetchWindow(ctx, pubStart, pubEnd, pageLimit)
	if err != nil && len(results) == 0 {
		return nil, err
	}
	if err != nil {
		c.log.Warnf("partial nvd fetch failed after %d vulns: %s", len(results), err)
	}
	c.log.Infof("got %d vulns in watch window (all severities)", len(results))

	// keep a stable order: newest published first
	sort.SliceStable(results, func(i, j int) bool {
		return results[i].Disclosure > results[j].Disclosure
	})
	return results, nil
}

// fetchWindow pulls up to pageLimit pages of ALL CVEs published within
// [pubStart, pubEnd), with no severity filter — collection is complete.
func (c *NVDCrawler) fetchWindow(ctx context.Context, pubStart, pubEnd string, pageLimit int) ([]*VulnInfo, error) {
	var results []*VulnInfo

	startIndex := 0
	for page := 0; page < pageLimit; page++ {
		if err := ctx.Err(); err != nil {
			return results, err
		}

		u := fmt.Sprintf("%s?resultsPerPage=%d&startIndex=%d&pubStartDate=%s&pubEndDate=%s",
			NVDCVEAPI, NVDResultsPerPage, startIndex, url.QueryEscape(pubStart), url.QueryEscape(pubEnd))

		var resp nvdCVEResponse
		res, err := c.client.R().SetContext(ctx).AddRetryCondition(
			func(resp *req.Response, err error) bool {
				if err != nil {
					return !errors.Is(err, context.Canceled)
				}
				if resp.StatusCode != 200 {
					c.log.Warnf("failed to get nvd data, status: %s, retrying", resp.Status)
					return true
				}
				return false
			}).Get(u)
		if err != nil {
			return nil, err
		}
		if err := res.UnmarshalJson(&resp); err != nil {
			return nil, errors.Wrap(err, "unmarshal nvd response")
		}

		for _, item := range resp.Vulnerabilities {
			vuln, ok := c.parseCVE(item.Cve)
			if ok {
				results = append(results, vuln)
			}
		}

		// pagination
		nextIndex := resp.StartIndex + resp.ResultsPerPage
		if nextIndex >= resp.TotalResults || len(resp.Vulnerabilities) == 0 {
			break
		}
		startIndex = nextIndex

		// be gentle with the NVD rate limit
		select {
		case <-ctx.Done():
			return results, ctx.Err()
		case <-time.After(1 * time.Second):
		}
	}

	return results, nil
}

// deriveSeverity derives the severity level from the CVE's own CVSS metrics:
// prefer the NVD-provided v3.1/v3.0 baseSeverity, fall back to score bands
// (v2 or otherwise), and use Unknown when no score exists at all.
func deriveSeverity(cve nvdCVE) SeverityLevel {
	for _, metrics := range [][]nvdCvssMetricV3{cve.Metrics.CvssMetricV31, cve.Metrics.CvssMetricV30} {
		for _, m := range metrics {
			if m.Type == "Primary" {
				return mapNvdSeverity(m.CvssData.BaseSeverity)
			}
		}
		if len(metrics) > 0 {
			return mapNvdSeverity(metrics[0].CvssData.BaseSeverity)
		}
	}
	score, _ := extractCvss(cve)
	switch {
	case score >= 9.0:
		return Critical
	case score >= 7.0:
		return High
	case score >= 4.0:
		return Medium
	case score > 0:
		return Low
	default:
		return Unknown
	}
}

func mapNvdSeverity(s string) SeverityLevel {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return Critical
	case "HIGH":
		return High
	case "MEDIUM":
		return Medium
	case "LOW":
		return Low
	default:
		return Unknown
	}
}

func (c *NVDCrawler) parseCVE(cve nvdCVE) (*VulnInfo, bool) {
	cveID := strings.TrimSpace(cve.ID)
	if cveID == "" {
		return nil, false
	}
	severity := deriveSeverity(cve)

	// title & description: prefer english, fallback to any language
	description := ""
	title := ""
	for _, desc := range cve.Descriptions {
		if desc.Lang == "en" {
			description = strings.TrimSpace(desc.Value)
			title = strings.TrimSpace(desc.Value)
			break
		}
	}
	if description == "" && len(cve.Descriptions) != 0 {
		description = strings.TrimSpace(cve.Descriptions[0].Value)
		title = description
	}
	title = c.truncateTitle(title)

	disclosure := ""
	for _, layout := range []string{
		"2006-01-02T15:04:05.000Z07:00",
		"2006-01-02T15:04:05.000",
		time.RFC3339,
	} {
		if t, err := time.Parse(layout, cve.Published); err == nil {
			disclosure = t.Format("2006-01-02")
			break
		}
	}

	references := make([]string, 0, len(cve.References))
	seenRef := make(map[string]struct{}, len(cve.References))
	for _, ref := range cve.References {
		u := strings.TrimSpace(ref.URL)
		if u == "" || !strings.HasPrefix(u, "http") {
			continue
		}
		if _, ok := seenRef[u]; ok {
			continue
		}
		seenRef[u] = struct{}{}
		references = append(references, u)
	}

	tags := c.extractCpeTags(cve)
	// prepend severity tag to make the value explicit in the push message
	realSeverity := severity
	tags = append([]string{string(realSeverity)}, tags...)

	score, vector := extractCvss(cve)
	cpeJSON := marshalJSON(extractCpeEntries(cve))
	pocJSON := marshalJSON(extractPocLinks(cve))

	vuln := &VulnInfo{
		UniqueKey:   cveID + "_NVD",
		Title:       title,
		Description: description,
		Severity:    realSeverity,
		CVE:         cveID,
		Disclosure:  disclosure,
		References:  references,
		From:        "https://nvd.nist.gov/vuln/detail/" + cveID,
		Tags:        tags,
		Creator:     c,
		CvssScore:   score,
		CvssVector:  vector,
		Cpe:         cpeJSON,
		Poc:         pocJSON,
	}
	return vuln, true
}

func (c *NVDCrawler) truncateTitle(title string) string {
	r := []rune(title)
	const maxLen = 120
	if len(r) <= maxLen {
		return title
	}
	return string(r[:maxLen]) + "..."
}

// extractCpeTags digs the affected vendor/product out of the CPE configurations
// and returns a small deduped tag list like "apache:http_server".
func (c *NVDCrawler) extractCpeTags(cve nvdCVE) []string {
	seen := make(map[string]struct{})
	var tags []string
	for _, entry := range extractCpeEntries(cve) {
		key := entry.Vendor + ":" + entry.Product
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		tags = append(tags, key)
		if len(tags) >= 5 {
			break
		}
	}
	return tags
}

// extractCpeEntries returns structured CPE match information for the detail view.
func extractCpeEntries(cve nvdCVE) []nvdCpeEntry {
	seen := make(map[string]struct{})
	var entries []nvdCpeEntry
	for _, cfg := range cve.Configurations {
		for _, node := range cfg.Nodes {
			for _, m := range node.CPEMatch {
				criteria := strings.TrimSpace(m.Criteria)
				if criteria == "" {
					continue
				}
				// cpe:2.3:part:vendor:product:version:...
				// split => [cpe, 2.3, part, vendor, product, version, ...]
				parts := strings.Split(criteria, ":")
				if len(parts) < 5 {
					continue
				}
				vendor := strings.TrimSpace(parts[3])
				product := strings.TrimSpace(parts[4])
				if vendor == "" || vendor == "*" || vendor == "n/a" {
					continue
				}
				key := strings.Join([]string{
					criteria,
					m.VersionStartIncluding,
					m.VersionStartExcluding,
					m.VersionEndIncluding,
					m.VersionEndExcluding,
				}, "|")
				if _, ok := seen[key]; ok {
					continue
				}
				seen[key] = struct{}{}
				entries = append(entries, nvdCpeEntry{
					Criteria:              criteria,
					Vendor:                vendor,
					Product:               product,
					Vulnerable:            m.Vulnerable,
					VersionStartIncluding: m.VersionStartIncluding,
					VersionStartExcluding: m.VersionStartExcluding,
					VersionEndIncluding:   m.VersionEndIncluding,
					VersionEndExcluding:   m.VersionEndExcluding,
				})
				if len(entries) >= 20 {
					return entries
				}
			}
		}
	}
	return entries
}

// extractCvss prefers CVSS v3.1 primary metrics, then v3.0, then v2.
func extractCvss(cve nvdCVE) (float64, string) {
	for _, group := range []struct {
		v31 []nvdCvssMetricV3
		v30 []nvdCvssMetricV3
		v2  []nvdCvssMetricV2
	}{
		{v31: cve.Metrics.CvssMetricV31},
		{v30: cve.Metrics.CvssMetricV30},
		{v2: cve.Metrics.CvssMetricV2},
	} {
		if len(group.v31) > 0 {
			for _, m := range group.v31 {
				if m.Type == "Primary" {
					return m.CvssData.BaseScore, m.CvssData.VectorString
				}
			}
			m := group.v31[0]
			return m.CvssData.BaseScore, m.CvssData.VectorString
		}
		if len(group.v30) > 0 {
			for _, m := range group.v30 {
				if m.Type == "Primary" {
					return m.CvssData.BaseScore, m.CvssData.VectorString
				}
			}
			m := group.v30[0]
			return m.CvssData.BaseScore, m.CvssData.VectorString
		}
		if len(group.v2) > 0 {
			for _, m := range group.v2 {
				if m.Type == "Primary" {
					return m.CvssData.BaseScore, m.CvssData.VectorString
				}
			}
			m := group.v2[0]
			return m.CvssData.BaseScore, m.CvssData.VectorString
		}
	}
	return 0, ""
}

// extractPocLinks keeps NVD references explicitly tagged as exploit, plus
// common PoC-hosting URLs, so the detail view can show them as EXP线索.
func extractPocLinks(cve nvdCVE) []string {
	seen := make(map[string]struct{})
	var links []string
	for _, ref := range cve.References {
		u := strings.TrimSpace(ref.URL)
		if u == "" || !strings.HasPrefix(u, "http") {
			continue
		}
		isExploit := false
		for _, tag := range ref.Tags {
			if strings.Contains(strings.ToLower(tag), "exploit") {
				isExploit = true
				break
			}
		}
		lower := strings.ToLower(u)
		if !isExploit && (strings.Contains(lower, "/exploit") ||
			strings.Contains(lower, "poc") ||
			strings.Contains(lower, "github.com") && strings.Contains(lower, "cve-")) {
			isExploit = true
		}
		if !isExploit {
			continue
		}
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		links = append(links, u)
		if len(links) >= 8 {
			break
		}
	}
	return links
}

func marshalJSON(v any) string {
	if v == nil {
		return ""
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

func (c *NVDCrawler) IsValuable(info *VulnInfo) bool {
	// collection is complete (all severities), but pushing still requires
	// medium or higher — LOW and unrated vulns are stored for the dashboard only.
	return info.Severity == Medium || info.Severity == High || info.Severity == Critical
}

// --- NVD CVE API JSON structures (subset we need) ---

type nvdCVEResponse struct {
	ResultsPerPage  int           `json:"resultsPerPage"`
	StartIndex      int           `json:"startIndex"`
	TotalResults    int           `json:"totalResults"`
	Format          string        `json:"format"`
	Version         string        `json:"version"`
	Timestamp       string        `json:"timestamp"`
	Vulnerabilities []nvdVulnItem `json:"vulnerabilities"`
}

type nvdVulnItem struct {
	Cve nvdCVE `json:"cve"`
}

type nvdCVE struct {
	ID               string             `json:"id"`
	SourceIdentifier string             `json:"sourceIdentifier"`
	Published        string             `json:"published"`
	LastModified     string             `json:"lastModified"`
	VulnStatus       string             `json:"vulnStatus"`
	Descriptions     []nvdDescription   `json:"descriptions"`
	References       []nvdReference     `json:"references"`
	Configurations   []nvdConfiguration `json:"configurations"`
	Metrics          nvdMetrics         `json:"metrics"`
}

type nvdMetrics struct {
	CvssMetricV31 []nvdCvssMetricV3 `json:"cvssMetricV31"`
	CvssMetricV30 []nvdCvssMetricV3 `json:"cvssMetricV30"`
	CvssMetricV2  []nvdCvssMetricV2 `json:"cvssMetricV2"`
}

type nvdCvssMetricV3 struct {
	Source   string `json:"source"`
	Type     string `json:"type"`
	CvssData struct {
		Version      string  `json:"version"`
		VectorString string  `json:"vectorString"`
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
}

type nvdCvssMetricV2 struct {
	Source   string `json:"source"`
	Type     string `json:"type"`
	CvssData struct {
		Version      string  `json:"version"`
		VectorString string  `json:"vectorString"`
		BaseScore    float64 `json:"baseScore"`
	} `json:"cvssData"`
}

type nvdCpeEntry struct {
	Criteria              string `json:"criteria"`
	Vendor                string `json:"vendor"`
	Product               string `json:"product"`
	Vulnerable            bool   `json:"vulnerable"`
	VersionStartIncluding string `json:"version_start_including,omitempty"`
	VersionStartExcluding string `json:"version_start_excluding,omitempty"`
	VersionEndIncluding   string `json:"version_end_including,omitempty"`
	VersionEndExcluding   string `json:"version_end_excluding,omitempty"`
}

type nvdDescription struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type nvdReference struct {
	URL    string   `json:"url"`
	Source string   `json:"source"`
	Tags   []string `json:"tags"`
}

type nvdConfiguration struct {
	Nodes []nvdConfigurationNode `json:"nodes"`
}

type nvdConfigurationNode struct {
	CPEMatch []nvdCPEMatch `json:"cpeMatch"`
}

type nvdCPEMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
}

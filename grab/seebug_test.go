package grab

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/stretchr/testify/require"
)

func TestParseSeebugPageCount(t *testing.T) {
	cases := []struct {
		name string
		html string
		want int
		ok   bool
	}{
		{
			name: "pagination links",
			html: `<ul class="pagination"><li><a href="/vuldb/vulnerabilities?page=1">1</a></li><li><a href="/vuldb/vulnerabilities?page=7">7</a></li><li><a href="/vuldb/vulnerabilities?page=8">下一页</a></li></ul>`,
			want: 8, ok: true,
		},
		{
			name: "pagination text only",
			html: `<ul class="pagination"><li>上一页</li><li>2</li><li>3</li><li>下一页</li></ul>`,
			want: 3, ok: true,
		},
		{
			name: "redesigned links",
			html: `<nav><a href="https://www.seebug.org/vuldb/vulnerabilities?page=12">末页</a></nav>`,
			want: 12, ok: true,
		},
		{
			name: "waf challenge page",
			html: `<script>document.cookie='__jsl_clearance_s=1'</script>`,
			want: 0, ok: false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc, err := goquery.NewDocumentFromReader(strings.NewReader(c.html))
			require.NoError(t, err)
			got, ok := parseSeebugPageCount(doc)
			require.Equal(t, c.ok, ok)
			require.Equal(t, c.want, got)
		})
	}
}

func TestSeebug(t *testing.T) {
	assert := require.New(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*300)
	defer cancel()
	grab := NewSeebugCrawler()
	vulns, err := grab.GetUpdate(ctx, 2)
	if err != nil && (strings.Contains(err.Error(), "521") || strings.Contains(err.Error(), "pagination node")) {
		t.Skipf("seebug 站点 WAF 拦截，跳过联网测试: %v", err)
	}
	assert.Nil(err)

	count := 0
	for _, v := range vulns {
		t.Logf("get vuln info %s", v)
		count++
		assert.NotEmpty(v.UniqueKey)
		//assert.NotEmpty(v.Description)
		assert.NotEmpty(v.Title)
		assert.NotEmpty(v.Disclosure)
		assert.NotEmpty(v.From)
	}
	assert.Equal(count, 40)
}

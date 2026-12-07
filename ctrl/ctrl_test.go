package ctrl

import (
	"context"
	"fmt"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/zema1/watchvuln/grab"
)

func TestGithubSearch(t *testing.T) {
	t.Skipf("local tests")
	assert := require.New(t)

	app, err := NewApp(&WatchVulnAppConfig{
		DBConn:   "sqlite3://vuln_v3.sqlite3",
		Sources:  nil,
		Interval: "30h",
		Version:  "",
	})
	assert.Nil(err)
	links, err := app.FindGithubPoc(context.Background(), "CVE-2023-37582")
	assert.Nil(err)
	fmt.Println(links)
}

func TestReMatch(t *testing.T) {
	re := regexp.MustCompile("(?i)[\b/_]CVE-2023-37582[\b/_]")
	fmt.Println(re.MatchString("https://github.com/Malayke/CVE-2023-37582_EXPLOIT"))
}

func TestSkipCVEByCVSS(t *testing.T) {
	cases := []struct {
		name string
		vuln *grab.VulnInfo
		min  float64
		skip bool
	}{
		{"带 CVE 且评分低于阈值", &grab.VulnInfo{CVE: "CVE-2026-0001", CvssScore: 6.9}, 7, true},
		{"带 CVE 且评分等于阈值", &grab.VulnInfo{CVE: "CVE-2026-0002", CvssScore: 7.0}, 7, false},
		{"带 CVE 且评分高于阈值", &grab.VulnInfo{CVE: "CVE-2026-0003", CvssScore: 9.8}, 7, false},
		{"未评分的 CVE 不限制", &grab.VulnInfo{CVE: "CVE-2026-0004", CvssScore: 0}, 7, false},
		{"无 CVE 编号不受限制", &grab.VulnInfo{CvssScore: 4.4}, 7, false},
		{"阈值为 0 表示关闭过滤", &grab.VulnInfo{CVE: "CVE-2026-0005", CvssScore: 4.4}, 0, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			require.Equal(t, c.skip, skipCVEByCVSS(c.vuln, c.min))
		})
	}
}

func TestCVECVSSMinConfigDefault(t *testing.T) {
	cfg := &WatchVulnAppConfig{}
	cfg.Init()
	require.Equal(t, float64(7), cfg.CVECVSSMin)

	custom := &WatchVulnAppConfig{CVECVSSMin: 9.5}
	custom.Init()
	require.Equal(t, 9.5, custom.CVECVSSMin)
}

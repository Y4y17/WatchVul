package ctrl

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/go-multierror"
	"github.com/pkg/errors"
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

func TestFlattenCollectErrors(t *testing.T) {
	merr := multierror.Append(nil,
		errors.New("kev: request failed\nGet \"https://example.com/feed\": context deadline exceeded"),
		errors.New("oscs: 500\nserver busy"),
	)
	flat := flattenCollectErrors(merr)
	require.NotContains(t, flat, "\n")
	require.Contains(t, flat, "kev: request failed")
	require.Contains(t, flat, "context deadline exceeded")
	require.Contains(t, flat, "oscs: 500")
	require.Contains(t, flat, "server busy")
	require.Equal(t, 1, strings.Count(flat, "|"))

	require.Equal(t, "", flattenCollectErrors(nil))
	require.Equal(t, "single error", flattenCollectErrors(errors.New("single\n error")))
}

func TestSkipPushByAIRelation(t *testing.T) {
	on := true
	off := false
	cases := []struct {
		name     string
		cfg      AIFilterConfig
		judgment AIJudgment
		want     bool
	}{
		{"AI 关闭时不拦截", AIFilterConfig{Enabled: false, PushOnlyRelated: &on}, AIJudgment{Related: false}, false},
		{"未配置门槛时不拦截", AIFilterConfig{Enabled: true}, AIJudgment{Related: false}, false},
		{"门槛关闭时不拦截", AIFilterConfig{Enabled: true, PushOnlyRelated: &off}, AIJudgment{Related: false}, false},
		{"相关漏洞正常推送", AIFilterConfig{Enabled: true, PushOnlyRelated: &on}, AIJudgment{Related: true}, false},
		{"非相关漏洞跳过推送", AIFilterConfig{Enabled: true, PushOnlyRelated: &on}, AIJudgment{Related: false}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			require.Equal(t, c.want, skipPushByAIRelation(c.cfg, c.judgment))
		})
	}
}

func TestPushOnlyRelatedDefault(t *testing.T) {
	cfg := &WatchVulnAppConfig{}
	cfg.Init()
	require.NotNil(t, cfg.AIFilter.PushOnlyRelated)
	require.True(t, *cfg.AIFilter.PushOnlyRelated, "未配置时默认只推送 AI 相关漏洞")

	off := false
	custom := &WatchVulnAppConfig{AIFilter: AIFilterConfig{PushOnlyRelated: &off}}
	custom.Init()
	require.False(t, *custom.AIFilter.PushOnlyRelated, "显式 false 应保留全量推送行为")
}

func TestCVECVSSMinConfigDefault(t *testing.T) {
	cfg := &WatchVulnAppConfig{}
	cfg.Init()
	require.Equal(t, float64(7), cfg.CVECVSSMin)

	custom := &WatchVulnAppConfig{CVECVSSMin: 9.5}
	custom.Init()
	require.Equal(t, 9.5, custom.CVECVSSMin)
}

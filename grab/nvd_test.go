package grab

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestNVD(t *testing.T) {
	assert := require.New(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*180)
	defer cancel()

	grab := NewNVDCrawler()
	vulns, err := grab.GetUpdate(ctx, 1)
	assert.Nil(err)

	count := 0
	for _, v := range vulns {
		t.Logf("get vuln info %s", v)
		count++
		assert.NotEmpty(v.UniqueKey)
		assert.NotEmpty(v.CVE)
		assert.NotEmpty(v.Title)
		assert.NotEmpty(v.Disclosure)
		// collection is complete now: every severity level may appear,
		// including low and unrated ones
		assert.Contains([]SeverityLevel{Low, Medium, High, Critical, Unknown}, v.Severity,
			"unexpected severity level %s", v.Severity)
		// pushing still requires medium or higher
		assert.Equal(grab.IsValuable(v), v.Severity == Medium || v.Severity == High || v.Severity == Critical)
	}
	// there are usually plenty of CVEs in a week
	assert.NotZero(count)
}

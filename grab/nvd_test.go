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
		// severity should be medium or higher because NVD query filters >= medium
		assert.True(v.Severity == Medium || v.Severity == High || v.Severity == Critical,
			"unexpected severity level %s", v.Severity)
		assert.True(grab.IsValuable(v))
	}
	// there are usually more than zero medium+ CVEs in a week
	assert.NotZero(count)
}

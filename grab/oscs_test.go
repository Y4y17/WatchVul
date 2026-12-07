package grab

import (
	"context"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestOSCS(t *testing.T) {
	assert := require.New(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*300)
	defer cancel()
	grab := NewOSCSCrawler()
	vulns, err := grab.GetUpdate(ctx, 3)
	assert.Nil(err)

	count := 0
	for _, v := range vulns {
		t.Logf("get vuln info %s", v)
		count++
		assert.NotEmpty(v.UniqueKey)
		assert.NotEmpty(v.Description)
		assert.NotEmpty(v.Title)
		assert.NotEmpty(v.Disclosure)
		assert.NotEmpty(v.From)
	}
	// OSCS 是实时数据源：情报总数随时间变化，且详情接口偶发失败时
	// 爬虫会跳过该条以保证整源可用性，因此不能断言固定条数。
	// 只校验「非空 + 不超过 3 页上限」。
	assert.Greater(count, 0)
	assert.LessOrEqual(count, OSCSPageSize*3)
}

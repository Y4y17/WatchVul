package grab

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/imroc/req/v3"
	"github.com/stretchr/testify/require"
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

// 异常响应必须在送入 JSON 解析器前被拦截，避免「response error success」
// 这类误导性日志，也避免 HTML 页面被误当 JSON 解析。
func TestDecodeOSCSJSONGuards(t *testing.T) {
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("http_proxy", "")
	t.Setenv("https_proxy", "")

	tests := []struct {
		name    string
		status  int
		ct      string
		body    string
		wantErr string
	}{
		{"html", 200, "text/html", "<!DOCTYPE html><html>验证码</html>", "unexpected content-type"},
		{"empty", 200, "application/json", "", "empty response body"},
		{"server error", 500, "application/json", `{"code":500}`, "unexpected HTTP status"},
		{"broken json", 200, "application/json", `{oops`, "invalid JSON"},
		{"html body with json header", 200, "application/json", "<html>not json</html>", "non-JSON response"},
		{"valid", 200, "application/json; charset=utf-8", `{"data":{"total":0,"data":[]},"success":true,"code":200,"info":"success"}`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.ct != "" {
					w.Header().Set("Content-Type", tt.ct)
				}
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer srv.Close()

			resp, err := req.C().R().Get(srv.URL)
			require.NoError(t, err)
			var out oscsListResp
			err = decodeOSCSJSON(resp, &out)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			require.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

// 接口业务成功但 data 为空（已下架条目）应作为静默跳过信号，
// 而不再打 ERROR 级日志。
func TestOSCSEmptyDetailSkipped(t *testing.T) {
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("http_proxy", "")
	t.Setenv("https_proxy", "")

	oldBase := oscsAPIBase
	defer func() { oscsAPIBase = oldBase }()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch r.URL.Path {
		case "/oscs/v1/intelligence/list":
			_, _ = w.Write([]byte(`{"data":{"total":1,"data":[{"mps":"MPS-qbkj-1z9n","url":"https://www.oscs1024.com/hd/MPS-qbkj-1z9n","intelligence_type":1,"is_push":1}]},"success":true,"code":200,"info":"success"}`))
		case "/oscs/v1/vdb/info":
			_, _ = w.Write([]byte(`{"data":[],"success":true,"code":200,"info":"success"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	oscsAPIBase = srv.URL

	c := NewOSCSCrawler().(*OSCSCrawler)
	_, err := c.parseSingeVuln(context.Background(), "MPS-qbkj-1z9n")
	require.Error(t, err)
	if !errors.Is(err, errOSCSNoData) {
		t.Fatalf("expected errOSCSNoData, got %v", err)
	}

	vulns, err := c.parsePage(context.Background(), 1)
	require.NoError(t, err)
	require.Empty(t, vulns, "下架条目不应进入采集结果")
}

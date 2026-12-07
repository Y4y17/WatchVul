package ctrl

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestRetry404DelaySequence 锁定 404 专用退避序列：约 2/5/10/15/20 秒。
func TestRetry404DelaySequence(t *testing.T) {
	want := []time.Duration{2, 5, 10, 15, 20, 20}
	for i, w := range want {
		if got := retry404Delay(i); got != w*time.Second {
			t.Errorf("retry404Delay(%d) = %s，期望 %s", i, got, w*time.Second)
		}
	}
}

// TestChatRecoversFrom404 验证：首次 404（路由未就绪）后长退避重试能成功。
func TestChatRecoversFrom404(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"detail":"Not Found"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"ok\":true}"}}]}`))
	}))
	defer srv.Close()

	cfg := AIFilterConfig{
		BaseURL: srv.URL + "/v1", Model: "test-model", TimeoutSec: 10,
		ReadyWaitSec: 30, Retry404Attempts: 3, CompensateDelaySec: 1,
	}
	client := newAIClient(cfg)
	got, err := client.chat(context.Background(), "sys", "user")
	if err != nil {
		t.Fatalf("404 后重试应成功，实际失败: %v", err)
	}
	if !strings.Contains(got, `"ok":true`) {
		t.Fatalf("返回内容异常: %s", got)
	}
	if calls != 2 {
		t.Fatalf("期望 2 次调用（1 次 404 + 1 次成功），实际 %d", calls)
	}
}

// TestChatNon404UsesFastRetry 验证非 404 错误仍走 3 次快速重试（不因配置而变慢）。
func TestChatNon404UsesFastRetry(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"busy"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"content": "OK"}}},
		})
	}))
	defer srv.Close()

	cfg := AIFilterConfig{BaseURL: srv.URL + "/v1", Model: "test", TimeoutSec: 10, Retry404Attempts: 6}
	client := newAIClient(cfg)
	got, err := client.chat(context.Background(), "sys", "user")
	if err != nil || !strings.Contains(got, "OK") {
		t.Fatalf("5xx 后快速重试应成功: got=%q err=%v", got, err)
	}
	if calls != 3 {
		t.Fatalf("期望 3 次调用，实际 %d", calls)
	}
}

// TestWaitForAIReadySuccess 模型正常时，就绪探测应一次成功。
func TestWaitForAIReadySuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"OK"}}]}`))
	}))
	defer srv.Close()

	cfg := AIFilterConfig{BaseURL: srv.URL + "/v1", Model: "test", TimeoutSec: 10, ReadyWaitSec: 10}
	var logs []string
	if err := waitForAIReady(context.Background(), cfg, func(f string, a ...any) {
		logs = append(logs, f)
	}); err != nil {
		t.Fatalf("就绪探测应成功: %v", err)
	}
	if len(logs) == 0 || !strings.Contains(logs[0], "已就绪") {
		t.Fatalf("应记录就绪日志，实际: %v", logs)
	}
}

// TestWaitForAIReadyCancel 上下文取消时应立即退出，不空等到超时。
func TestWaitForAIReadyCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"detail":"Not Found"}`))
	}))
	defer srv.Close()

	cfg := AIFilterConfig{BaseURL: srv.URL + "/v1", Model: "test", TimeoutSec: 10, ReadyWaitSec: 60}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if err := waitForAIReady(ctx, cfg, nil); err == nil {
		t.Fatal("已取消的上下文应返回错误")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("上下文取消后不应长时间等待")
	}
}

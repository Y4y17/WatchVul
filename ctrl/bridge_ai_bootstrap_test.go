package ctrl

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// TestBridgeAIBootstrapCommand 验证 Web 下发的 ai_bootstrap 命令能被 Bridge 识别并交给 handler。
// 不做真实模型调用，只验证命令通道的接线（Web → web_commands → Bridge → handler）。
func TestBridgeAIBootstrapCommand(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "bridge.sqlite3")
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE web_commands (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		type TEXT NOT NULL,
		payload TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'pending',
		result TEXT NOT NULL DEFAULT '',
		error TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL,
		finished_at TEXT
	)`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO web_commands (type, payload, status, created_at)
		VALUES ('ai_bootstrap', '{"max_docs":3,"max_scan":50,"force":true}', 'pending', ?)`,
		bridgeNow()); err != nil {
		t.Fatal(err)
	}
	raw.Close()

	b := NewBridge("sqlite://"+filepath.ToSlash(dbPath), "test", time.Hour, 1)
	if !b.enabled {
		t.Fatal("Bridge 应启用")
	}
	defer b.db.Close()

	called := make(chan string, 1)
	b.SetAIBootstrapHandler(func(commandID int64, payload string) (string, error) {
		called <- payload
		return "AI 报告生成完成 · 扫描 50 条，生成 3 份（补偿 0 份），耗时 1s", nil
	})

	// 复用生产 PollCommand + 生产命令分派器：原子领命令、异步执行 handler、写回结果。
	b.PollCommand(b.commandHandler())

	select {
	case got := <-called:
		if got != `{"max_docs":3,"max_scan":50,"force":true}` {
			t.Fatalf("handler 收到的 payload 不符: %s", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ai_bootstrap handler 未被调用")
	}

	// 等异步写回完成
	deadline := time.Now().Add(3 * time.Second)
	for {
		var status, result string
		if err := b.db.QueryRow(`SELECT status, result FROM web_commands WHERE type='ai_bootstrap'`).Scan(&status, &result); err != nil {
			t.Fatal(err)
		}
		if status == "done" {
			if result == "" {
				t.Fatal("结果应被写回")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("命令未写回完成，status=%s", status)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

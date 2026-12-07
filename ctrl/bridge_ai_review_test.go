package ctrl

import (
	"database/sql"
	"path/filepath"
	"testing"
)

// 重新生成文档时必须复位审核状态，防止已通过的单子被新内容静默替换。
func TestSaveAIDocResetsReviewState(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "bridge.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(bridgeSchema); err != nil {
		t.Fatal(err)
	}
	if err := ensureAIDocReviewColumns(db); err != nil {
		t.Fatal(err)
	}

	b := &Bridge{db: db, enabled: true}
	j := AIJudgment{Related: true, Confidence: 0.9, Product: "Dify", Category: "ai-native", Reason: "LLM 应用平台", Source: "model"}
	doc := &AIDocument{Name: "Dify RCE", Product: "Dify", POC: "暂无公开 POC"}

	b.SaveAIDoc("CVE-2099-0001_NVD", "Dify RCE", "严重", "CVE-2099-0001", j, doc, "# Dify RCE\n", "", "test-model", "")

	var status, reviewer, note, reviewedAt, sync string
	var version int
	query := `SELECT review_status, reviewer, review_note, reviewed_at, sync_status, doc_version FROM web_ai_docs WHERE vuln_key=?`
	if err := db.QueryRow(query, "CVE-2099-0001_NVD").Scan(&status, &reviewer, &note, &reviewedAt, &sync, &version); err != nil {
		t.Fatal(err)
	}
	if status != "pending" || sync != "not_synced" || version != 1 {
		t.Fatalf("初始审核状态异常: %s / %s / v%d", status, sync, version)
	}

	if _, err := db.Exec(`UPDATE web_ai_docs SET review_status='approved', reviewer='admin',
		review_note='ok', reviewed_at='2026-12-03 12:00:00', sync_status='pending' WHERE vuln_key=?`,
		"CVE-2099-0001_NVD"); err != nil {
		t.Fatal(err)
	}

	b.SaveAIDoc("CVE-2099-0001_NVD", "Dify RCE", "严重", "CVE-2099-0001", j, doc, "# Dify RCE v2\n", "", "test-model", "")
	if err := db.QueryRow(query, "CVE-2099-0001_NVD").Scan(&status, &reviewer, &note, &reviewedAt, &sync, &version); err != nil {
		t.Fatal(err)
	}
	if status != "pending" || reviewer != "" || note != "" || reviewedAt != "" || sync != "not_synced" || version != 2 {
		t.Fatalf("重新生成后未复位审核状态: %s / %s / %s / %s / %s / v%d", status, reviewer, note, reviewedAt, sync, version)
	}
}

// 自动生成并推送成功的文档应直接进入 approved/synced，不再进入人工审核队列。
func TestSaveAIDocAutoApproved(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "bridge.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(bridgeSchema); err != nil {
		t.Fatal(err)
	}
	if err := ensureAIDocReviewColumns(db); err != nil {
		t.Fatal(err)
	}

	b := &Bridge{db: db, enabled: true}
	j := AIJudgment{Related: true, Confidence: 0.95, Product: "Dify", Source: "model"}
	doc := &AIDocument{Name: "Dify RCE", Detail: "沙箱缺失"}
	b.SaveAIDocAutoApproved("CVE-2099-0002_NVD", "Dify RCE", "严重", "CVE-2099-0002", j, doc, "# Dify RCE\n", "/tmp/dify.md", "test-model")

	var status, reviewer, note, reviewedAt, sync string
	if err := db.QueryRow(`SELECT review_status, reviewer, review_note, reviewed_at, sync_status FROM web_ai_docs WHERE vuln_key=?`,
		"CVE-2099-0002_NVD").Scan(&status, &reviewer, &note, &reviewedAt, &sync); err != nil {
		t.Fatal(err)
	}
	if status != "approved" || sync != "synced" || reviewer != "auto" || reviewedAt == "" {
		t.Fatalf("自动审核状态异常: status=%s sync=%s reviewer=%s reviewedAt=%s", status, sync, reviewer, reviewedAt)
	}
}

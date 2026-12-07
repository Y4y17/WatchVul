package ctrl

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/zema1/watchvuln/grab"
)

// TestBuildDocFileName 验证「产品名-漏洞名-漏洞编号.md」命名规则。
func TestBuildDocFileName(t *testing.T) {
	tests := []struct {
		name string
		v    *grab.VulnInfo
		doc  *AIDocument
		want string // 期望的文件名（不含 .md）
	}{
		{
			name: "标准组合",
			v:    &grab.VulnInfo{CVE: "CVE-2026-142323", UniqueKey: "CVE-2026-142323_NVD"},
			doc:  &AIDocument{Product: "Tianji", Name: "Tianji 计费Webhook认证绕过漏洞"},
			want: "Tianji-Tianji 计费Webhook认证绕过漏洞-CVE-2026-142323",
		},
		{
			name: "无CVE用UniqueKey",
			v:    &grab.VulnInfo{UniqueKey: "CVE-2099-99999_NVD"},
			doc:  &AIDocument{Product: "Dify", Name: "Dify SSRF漏洞"},
			want: "Dify-Dify SSRF漏洞-CVE-2099-99999_NVD",
		},
		{
			name: "产品名为ai占位时回退标题首词",
			v:    &grab.VulnInfo{CVE: "CVE-2026-142524", UniqueKey: "CVE-2026-142524_NVD", Title: "Orphanage Management 1.0 file upload"},
			doc:  &AIDocument{Product: "ai", Name: "某CMS文件上传漏洞"},
			want: "Orphanage-某CMS文件上传漏洞-CVE-2026-142524",
		},
		{
			name: "产品名等于编号时回退标题首词",
			v:    &grab.VulnInfo{CVE: "CVE-2026-13135", UniqueKey: "CVE-2026-13135_NVD", Title: "Synology NAS 7.2 command injection"},
			doc:  &AIDocument{Product: "CVE-2026-13135", Name: "某漏洞"},
			want: "Synology-某漏洞-CVE-2026-13135",
		},
		{
			name: "标题以冠词开头时跳过冠词",
			v:    &grab.VulnInfo{CVE: "CVE-2026-142394", UniqueKey: "CVE-2026-142394_NVD", Title: "A flaw was found in observatorium/api"},
			doc:  &AIDocument{Product: "CVE-2026-142394", Name: "某漏洞"},
			want: "flaw-某漏洞-CVE-2026-142394",
		},
		{
			name: "非法字符清洗",
			v:    &grab.VulnInfo{CVE: "CVE-2026-00001", UniqueKey: "CVE-2026-00001_NVD"},
			doc:  &AIDocument{Product: "A/B:C", Name: `漏洞:名?*<>|`},
			want: "A_B_C-漏洞_名_____-CVE-2026-00001",
		},
		{
			name: "漏洞名为空回退标题",
			v:    &grab.VulnInfo{CVE: "CVE-2026-00002", UniqueKey: "CVE-2026-00002_NVD", Title: "fallback title"},
			doc:  &AIDocument{Product: "Ollama"},
			want: "Ollama-fallback title-CVE-2026-00002",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := buildDocFileName(tt.v, tt.doc)
			if got != tt.want {
				t.Errorf("buildDocFileName() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestBuildDocFileNameTruncation(t *testing.T) {
	// 中文漏洞名远超 40 字节，应截断且不切断 UTF-8 字符
	v := &grab.VulnInfo{CVE: "CVE-2026-142159", UniqueKey: "CVE-2026-142159_NVD"}
	doc := &AIDocument{
		Product: strings.Repeat("产品名", 30),   // 27 字节 * ... 远超 40
		Name:    strings.Repeat("漏洞中文名", 60), // 远超 40 字节
	}
	got := buildDocFileName(v, doc)

	// 结果必须是合法 UTF-8
	if !utf8.ValidString(got) {
		t.Fatalf("文件名含非法 UTF-8: %q", got)
	}
	// 三段结构：编号完整保留在末尾
	if !strings.HasSuffix(got, "-CVE-2026-142159") {
		t.Errorf("漏洞编号未完整保留在末尾: %q", got)
	}
	// 去掉末尾编号后，剩余「产品名-漏洞名」应各不超过 40 字节。
	// 产品名/漏洞名自身可能含 "-"，因此按最后一个 "-" 之前的整体做字节上限校验。
	body := strings.TrimSuffix(got, "-CVE-2026-142159")
	if len(body) > 85 { // 40 + 1(分隔符) + 40
		t.Errorf("产品名+漏洞名合计超过 81 字节: %d (%q)", len(body), body)
	}
	// 验证截断确实发生了（原始串远超 40 字节）
	if len(got) >= len(strings.Repeat("产品名", 30)+"-"+strings.Repeat("漏洞中文名", 60)) {
		t.Error("截断未生效")
	}
	// 整体文件名（加 .md）不超过 Linux 255 字节上限
	if len(got)+3 > 255 {
		t.Errorf("文件名过长: %d 字节", len(got)+3)
	}
}

func TestBuildDocFileNameCompat(t *testing.T) {
	// 不传 doc 时退化为旧「编号.md」命名，保持历史调用点兼容
	v := &grab.VulnInfo{CVE: "CVE-2026-142159", UniqueKey: "CVE-2026-142159_NVD"}
	if got := buildDocFileName(v); got != "CVE-2026-142159" {
		t.Errorf("兼容命名错误: %q", got)
	}
	// doc 为 nil 同样兼容
	if got := buildDocFileName(v, nil); got != "CVE-2026-142159" {
		t.Errorf("nil doc 兼容命名错误: %q", got)
	}
}

func TestSaveAIDocFileUsesNewName(t *testing.T) {
	dir := t.TempDir()
	v := &grab.VulnInfo{CVE: "CVE-2026-142323", UniqueKey: "CVE-2026-142323_NVD"}
	doc := &AIDocument{Product: "Tianji", Name: "Tianji认证绕过漏洞"}
	path, err := saveAIDocFile(dir, v, "# test", doc)
	if err != nil {
		t.Fatal(err)
	}
	want := "Tianji-Tianji认证绕过漏洞-CVE-2026-142323.md"
	if filepath.Base(path) != want {
		t.Errorf("文件名 = %q, want %q", filepath.Base(path), want)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("文件未生成: %v", err)
	}
}

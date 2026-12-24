package service

// 离线案件导出的离线单测：文件名收窄与快照路径穿越（硬规则 2）。zip 的整体
// 组装在 test/ 的集成测试里用真实实体跑。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSafeCaseName(t *testing.T) {
	cases := map[string]string{
		"VP-2026-000001": "VP-2026-000001",
		// 点号保留（文件扩展名要用），但路径分隔符一律换掉——结果里不可能再出现路径。
		"../../etc/passwd": ".._.._etc_passwd",
		"a/b\\c":           "a_b_c",
		"":                 "x",
		"中文":               "__",
	}
	for in, want := range cases {
		if got := safeCaseName(in); got != want {
			t.Errorf("safeCaseName(%q) = %q, want %q", in, got, want)
		}
	}
	if got := safeCaseName(strings.Repeat("a", 200)); len(got) != 64 {
		t.Fatalf("超长名应截到 64 字符，实际 %d", len(got))
	}
}

func TestReadSnapshotTextFilesRejectsTraversal(t *testing.T) {
	// 归档根目录是相对路径 data/intel/archives，切到临时目录里造夹具。
	t.Chdir(t.TempDir())
	root := filepath.Join("data", "intel", "archives", "aaaa")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "b.yaml"), []byte("id: b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "a.yaml"), []byte("id: a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 根目录之外的「机密」文件：穿越路径不得读到它。
	outside := filepath.Join("data", "intel", "secret.txt")
	if err := os.WriteFile(outside, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	// storage_path 的口径是相对进程工作目录（写入方落的也是这个形态）。
	files, err := readSnapshotTextFiles("data/intel/archives/aaaa")
	if err != nil {
		t.Fatalf("正常快照目录应可读: %v", err)
	}
	if len(files) != 2 || files[0].name != "a.yaml" || files[1].name != "b.yaml" {
		t.Fatalf("应按文件名排序读出 2 个文件: %+v", files)
	}

	for _, bad := range []string{"../secret.txt", "../../secret.txt", "aaaa/../../../secret.txt"} {
		got, err := readSnapshotTextFiles(bad)
		if err == nil {
			t.Fatalf("越界路径 %q 应被拒绝，实际读到 %d 个文件", bad, len(got))
		}
		for _, f := range got {
			if strings.Contains(string(f.data), "top-secret") {
				t.Fatalf("越界路径 %q 读到了归档根目录之外的文件", bad)
			}
		}
	}
}

func TestCaseDisclaimerMentionsUntrustedPOC(t *testing.T) {
	if !strings.Contains(intelCaseDisclaimer, "不可信数据") || !strings.Contains(intelCaseDisclaimer, "AI 生成") {
		t.Fatal("免责说明必须写明 PoC 是不可信数据、并提示 AI 生成内容（UI-DESIGN §9）")
	}
}

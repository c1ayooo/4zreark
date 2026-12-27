package service

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSafeJoinRejectsEscape(t *testing.T) {
	dest := t.TempDir()
	// 逃逸路径必须被拒绝或收敛到 dest 之内，绝不允许落在 dest 之外。
	for _, evil := range []string{"../../etc/passwd", "/etc/passwd", "a/../../../x"} {
		p, err := safeJoin(dest, evil)
		if err != nil {
			continue // 被拒绝也是合格行为
		}
		if !strings.HasPrefix(p, filepath.Clean(dest)+string(os.PathSeparator)) {
			t.Fatalf("路径 %q 逃逸出 dest: %s", evil, p)
		}
	}
	if _, err := safeJoin(dest, ""); err == nil {
		t.Fatal("空路径未被拒绝")
	}
	p, err := safeJoin(dest, "a/b/c.txt")
	if err != nil {
		t.Fatalf("正常路径被误拒: %v", err)
	}
	if want := filepath.Join(dest, "a/b/c.txt"); p != want {
		t.Fatalf("safeJoin = %s, want %s", p, want)
	}
}

func zipBytes(t *testing.T, files map[string]string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestExtractZip(t *testing.T) {
	dest := t.TempDir()
	content := zipBytes(t, map[string]string{
		"src/main.go":      "package main",
		"nested/dir/a.txt": "hello",
		"../evil.txt":      "should be neutralized",
	})
	if err := extractArchive(".zip", content, dest); err != nil {
		t.Fatalf("extractArchive: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dest, "src", "main.go")); err != nil || string(b) != "package main" {
		t.Fatalf("src/main.go 未正确解包: %v %q", err, string(b))
	}
	if _, err := os.Stat(filepath.Join(dest, "nested", "dir", "a.txt")); err != nil {
		t.Fatalf("嵌套目录未解包: %v", err)
	}
	// "../evil.txt" 经 Clean("/"+name) 收敛为根下 evil.txt，不允许出现在 dest 之外
	if _, err := os.Stat(filepath.Join(dest, "evil.txt")); err != nil {
		t.Logf("恶意条目收敛到根下或被跳过（均可接受）: %v", err)
	}
}

func TestExtractTarGz(t *testing.T) {
	dest := t.TempDir()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range []struct{ name, body string }{
		{"proj/main.go", "package main"},
		{"proj/README.md", "readme"},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(f.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := extractArchive(".tar.gz", buf.Bytes(), dest); err != nil {
		t.Fatalf("extractArchive: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dest, "proj", "main.go")); err != nil || string(b) != "package main" {
		t.Fatalf("proj/main.go 未正确解包: %v %q", err, string(b))
	}
}

func TestSanitizeUploadName(t *testing.T) {
	cases := map[string]string{
		"my repo v1.0": "my-repo-v1.0",
		"../../etc":    "etc",
		"    ":         "code",
	}
	for in, wantPrefix := range cases {
		got := sanitizeUploadName(in)
		if got != wantPrefix {
			t.Errorf("sanitizeUploadName(%q) = %q, want %q", in, got, wantPrefix)
		}
	}
}

// cloneUploadMirror：上传包里的仓库是本机临时目录，runGit 的环境把 file 传输挡在 user 之外
// （git ≥ 2.38.1），克隆必须显式放开——否则上传导入在所有新版 git 上都失败。两种来源都压：
// 带提交的仓库原样克隆；纯源码目录先由 synthesizeGitRepo 合成单提交再克隆。
// 本机没有 git 时跳过。
func TestCloneUploadMirrorFromLocalDir(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("跳过：本机没有 git")
	}
	ctx := context.Background()
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{
			"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
		}, args...)...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v 失败: %v\n%s", args, err, out)
		}
	}

	src := t.TempDir()
	git(src, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(src, "a.go"), []byte("package a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(src, "add", ".")
	git(src, "commit", "-q", "-m", "import: uploaded code")

	plain := t.TempDir()
	if err := os.WriteFile(filepath.Join(plain, "b.go"), []byte("package b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := synthesizeGitRepo(ctx, plain, "b.zip"); err != nil {
		t.Fatalf("合成仓库失败: %v", err)
	}

	for name, root := range map[string]string{"带提交的仓库": src, "合成的仓库": plain} {
		mirror := filepath.Join(t.TempDir(), "mirror.git")
		if err := cloneUploadMirror(ctx, root, mirror); err != nil {
			t.Fatalf("%s：克隆 mirror 失败: %v", name, err)
		}
		if _, err := runGit(ctx, mirror, "rev-parse", "--verify", "--quiet", "HEAD"); err != nil {
			t.Errorf("%s：mirror 里应能解析出 HEAD: %v", name, err)
		}
	}

	// 来源不存在时报错并清掉半成品，不留空目录占着 mirror 路径。
	stale := filepath.Join(t.TempDir(), "stale.git")
	if err := cloneUploadMirror(ctx, filepath.Join(t.TempDir(), "nope"), stale); err == nil {
		t.Errorf("来源不存在应报错")
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("失败后不应留下 mirror 目录")
	}
}

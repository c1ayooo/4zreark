package kernel

import (
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// validateFingersTree 换入守门的单测：文件缺失 / 非 gzip / 正常快照三种形态。
// 完整解析与入库（SyncFingersSnapshot）需要数据库，集成验证走浏览器验收。

func writeTestSnapshot(t *testing.T, dir string, gz bool) {
	t.Helper()
	// validate 收到的是解包目录（内容直接在根下），与换入后的 tree/ 布局无关
	p := filepath.Join(dir, "resources", "fingers_http.json.gz")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if !gz {
		_, _ = f.WriteString("not gzip")
		return
	}
	w := gzip.NewWriter(f)
	_, _ = w.Write([]byte(`[]`))
	_ = w.Close()
}

func TestValidateFingersTree(t *testing.T) {
	t.Run("快照缺失拒绝换入", func(t *testing.T) {
		dir := t.TempDir()
		if err := validateFingersTree(dir); err == nil || !strings.Contains(err.Error(), "缺失") {
			t.Fatalf("want 缺失错误，got %v", err)
		}
	})
	t.Run("非 gzip 拒绝换入", func(t *testing.T) {
		dir := t.TempDir()
		writeTestSnapshot(t, dir, false)
		if err := validateFingersTree(dir); err == nil || !strings.Contains(err.Error(), "gzip") {
			t.Fatalf("want gzip 错误，got %v", err)
		}
	})
	t.Run("有效快照放行", func(t *testing.T) {
		dir := t.TempDir()
		writeTestSnapshot(t, dir, true)
		if err := validateFingersTree(dir); err != nil {
			t.Fatalf("有效快照不应拒绝：%v", err)
		}
	})
}

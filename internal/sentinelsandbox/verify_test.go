package sentinelsandbox

// EnsureRunnerBinary 表测：宿主二进制复制进沙箱 workdir、置可执行位、返回
// 容器内路径。不需要 docker。

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureRunnerBinary(t *testing.T) {
	workdir := t.TempDir()
	src := filepath.Join(t.TempDir(), "appbin")
	if err := os.WriteFile(src, []byte("fake-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	s := &VerifySandbox{Workdir: workdir}
	got, err := s.EnsureRunnerBinary(src)
	if err != nil {
		t.Fatalf("复制失败: %v", err)
	}
	if got != "/poc/neutron-runner" {
		t.Fatalf("容器内路径应为 /poc/neutron-runner，实际 %q", got)
	}
	dst := filepath.Join(workdir, "neutron-runner")
	st, err := os.Stat(dst)
	if err != nil {
		t.Fatalf("沙箱内 runner 不存在: %v", err)
	}
	if st.Size() != int64(len("fake-binary")) {
		t.Fatalf("内容不完整: size=%d", st.Size())
	}
	if st.Mode().Perm()&0o111 == 0 {
		t.Fatal("runner 应有可执行位")
	}

	// 空源路径：fail-closed
	if _, err := (&VerifySandbox{Workdir: workdir}).EnsureRunnerBinary(""); err == nil {
		t.Fatal("空源路径应报错")
	}
}

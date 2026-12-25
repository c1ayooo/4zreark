package pocengine

// runner 端到端测试：httptest 假靶场 + 真实模板加载/执行，走 RunnerMain 全链路
// （stdout 注入 bytes.Buffer），覆盖命中、零命中与坏参数三个退出码分支。

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunnerMainHit(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/acme", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello acme-marker world"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	tmpl := filepath.Join(t.TempDir(), "hit.yaml")
	if err := os.WriteFile(tmpl, []byte(engineFixtureYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	code := RunnerMain([]string{"-u", srv.URL, "-t", tmpl, "-timeout", "60", "-rt", "5"}, &out)
	if code != 0 {
		t.Fatalf("命中场景退出码应为 0，实际 %d（输出 %q）", code, out.String())
	}
	got := out.String()
	if !strings.Contains(got, `"TemplateID":"zz-engine-test"`) && !strings.Contains(got, `"template_id":"zz-engine-test"`) {
		t.Fatalf("应有命中行（含模板 ID），实际 %q", got)
	}
	if !strings.Contains(got, `"summary":true`) {
		t.Fatalf("应收尾 summary 行，实际 %q", got)
	}
}

func TestRunnerMainNoHit(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	tmpl := filepath.Join(t.TempDir(), "miss.yaml")
	if err := os.WriteFile(tmpl, []byte(engineMissYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	code := RunnerMain([]string{"-u", srv.URL, "-t", tmpl, "-timeout", "60", "-rt", "5"}, &out)
	if code != 0 {
		t.Fatalf("零命中也是完成，退出码应为 0，实际 %d", code)
	}
	if strings.Contains(out.String(), `"summary":true`) == false || strings.Contains(out.String(), `"total":0`) == false {
		t.Fatalf("应零命中收尾，实际 %q", out.String())
	}
}

func TestRunnerMainBadInput(t *testing.T) {
	var out bytes.Buffer
	if code := RunnerMain([]string{"-u", "http://x", "-t", filepath.Join(t.TempDir(), "absent.yaml")}, &out); code != 2 {
		t.Fatalf("模板不存在退出码应为 2，实际 %d", code)
	}
	if code := RunnerMain([]string{"-t", "whatever"}, &out); code != 2 {
		t.Fatalf("缺 -u 退出码应为 2，实际 %d", code)
	}
}

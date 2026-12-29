package pocengine

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestAuditRunnerMain(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Poc-Audit-Token") != "one-time" {
			t.Errorf("一次性令牌未透传: %q", r.Header.Get("X-Poc-Audit-Token"))
		}
		body, _ := io.ReadAll(r.Body)
		if !bytes.Contains(body, []byte(`"model":"deepseek-v4.1-flash"`)) {
			t.Errorf("请求模型不符: %s", body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"risk_level\":\"safe\"}"}}],"usage":{"prompt_tokens":3,"completion_tokens":2}}`))
	}))
	defer srv.Close()
	path := t.TempDir() + "/request.json"
	if err := os.WriteFile(path, []byte(`{"model":"deepseek-v4.1-flash"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	code := AuditRunnerMain([]string{"-endpoint", srv.URL, "-token", "one-time", "-request", path}, &out)
	if code != 0 {
		t.Fatalf("runner 退出码 = %d，输出 %s", code, out.String())
	}
	if !bytes.Contains(out.Bytes(), []byte("prompt_tokens")) {
		t.Fatalf("未返回模型响应: %s", out.String())
	}
}

package webscan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 动态备份字典（§3.3）：域名切词 × 路径末段 × 8 备份后缀，每站约 30 条，
// 总预算封顶；内容判定仍走魔数/关键字强特征。

func tokensOf(t *testing.T, origin string) []string {
	t.Helper()
	got := dynamicBackupTokens(origin)
	if len(got) > fileLeakMaxTokens {
		t.Fatalf("token 应封顶 %d，got %v", fileLeakMaxTokens, got)
	}
	return got
}

func TestDynamicBackupTokensSubdomain(t *testing.T) {
	got := tokensOf(t, "https://api.example.com/")
	// 优先级：注册域 → 子域 → 完整域名（无路径末段、无多级链）
	want := []string{"example", "api", "api.example.com"}
	if len(got) != len(want) {
		t.Fatalf("token 应为 %v，got %v", want, got)
	}
	for i, w := range want {
		if got[i] != w {
			t.Fatalf("token[%d] 应为 %s，got %v", i, w, got)
		}
	}
}

func TestDynamicBackupTokensPathSegment(t *testing.T) {
	got := tokensOf(t, "https://example.com/login/admin.php")
	found := false
	for _, tok := range got {
		if tok == "admin" {
			found = true
		}
	}
	if !found {
		t.Fatalf("路径末段 admin（去扩展名）应入 token，got %v", got)
	}
}

func TestDynamicBackupTokensMultiLabelChain(t *testing.T) {
	got := tokensOf(t, "https://dev.api.example.com/")
	found := false
	for _, tok := range got {
		if tok == "dev.api" {
			found = true
		}
	}
	if !found {
		t.Fatalf("多级子域链 dev.api 应入 token，got %v", got)
	}
}

func TestDynamicBackupTokensRejects(t *testing.T) {
	if got := dynamicBackupTokens("https://123.45.67.89:8443/"); got != nil {
		t.Fatalf("IP 主机不应产出 token，got %v", got)
	}
	got := dynamicBackupTokens("https://123.example.com/")
	for _, tok := range got {
		if tok == "123" {
			t.Fatalf("纯数字 label 不应单独成 token，got %v", got)
		}
	}
	if len(got) != 2 || got[0] != "example" || got[1] != "123.example.com" {
		t.Fatalf("完整域名 token 保留，got %v", got)
	}
	if got := dynamicBackupTokens("https://www.example.com/"); got == nil || len(got) != 2 || got[0] != "example" || got[1] != "www.example.com" {
		t.Fatalf("www 子域 label 不入 token，但完整域名应保留，got %v", got)
	}
}

func TestDynamicBackupProbesShape(t *testing.T) {
	probes := dynamicBackupProbes("https://api.example.com/")
	if len(probes) == 0 || len(probes) > fileLeakMaxDynamicProbe {
		t.Fatalf("动态候选应在 1..%d 条，got %d", fileLeakMaxDynamicProbe, len(probes))
	}
	// 8 后缀齐全 + 与静态路径不重叠
	suffixSeen := map[string]bool{}
	staticPaths := map[string]bool{}
	for _, p := range fileLeakProbes {
		staticPaths[p.path] = true
	}
	for _, p := range probes {
		if !strings.HasPrefix(p.path, "/") || p.kind != "backup" {
			t.Fatalf("动态候选形态不对: %+v", p)
		}
		for _, s := range backupSuffixes {
			if strings.HasSuffix(p.path, s) {
				suffixSeen[s] = true
			}
		}
		if staticPaths[p.path] {
			t.Fatalf("动态候选与静态路径重叠: %s", p.path)
		}
	}
	if len(suffixSeen) != len(backupSuffixes) {
		t.Fatalf("8 个后缀都应出现，got %v", suffixSeen)
	}
}

func TestDynamicBackupProbesCap(t *testing.T) {
	probes := dynamicBackupProbes("https://dev.api.example.com/")
	if len(probes) > fileLeakMaxDynamicProbe {
		t.Fatalf("动态候选应封顶 %d，got %d", fileLeakMaxDynamicProbe, len(probes))
	}
}

// 端到端：动态候选 + 强特征判定 + 软 404 基线闸，命中站点名备份包。
func TestFileLeakDynamicBackupHit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/example.zip":
			w.Write([]byte("PK\x03\x04" + strings.Repeat("\x00", 128)))
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte("not found page"))
		}
	}))
	t.Cleanup(srv.Close)

	s := NewFileLeakScanner()
	probes := append(append([]fileLeakProbe{}, fileLeakProbes...), dynamicBackupProbes("https://example.com/")...)
	hits := s.scanOriginProbes(context.Background(), srv.URL, probes)
	found := false
	for _, h := range hits {
		if h.Path == "/example.zip" && h.Kind == "backup" && h.Severity == "high" {
			found = true
		}
	}
	if !found {
		t.Fatalf("动态候选 /example.zip 应命中，实际: %+v", hits)
	}
}

// .bak 命中需要源码特征：纯 200 文本不算。
func TestFileLeakDynamicBakNeedsSourceMarker(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/example.bak":
			w.Write([]byte("<?php\necho 'hi';\n" + strings.Repeat("x", 100)))
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte("not found page"))
		}
	}))
	t.Cleanup(srv.Close)

	s := NewFileLeakScanner()
	probes := append(append([]fileLeakProbe{}, fileLeakProbes...), dynamicBackupProbes("https://example.com/")...)
	hits := s.scanOriginProbes(context.Background(), srv.URL, probes)
	found := false
	for _, h := range hits {
		if h.Path == "/example.bak" && h.Severity == "medium" {
			found = true
		}
	}
	if !found {
		t.Fatalf("带源码特征的 .bak 应命中，实际: %+v", hits)
	}

	// 无源码特征的响应不命中
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/example.bak" {
			w.Write([]byte(strings.Repeat("plain text ", 20)))
		} else {
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte("not found page"))
		}
	}))
	t.Cleanup(srv2.Close)
	hits2 := s.scanOriginProbes(context.Background(), srv2.URL, probes)
	for _, h := range hits2 {
		if h.Path == "/example.bak" {
			t.Fatalf("无源码特征的 .bak 不应命中: %+v", h)
		}
	}
}

// ScanOrigin 公开入口：动态候选自动并入（httptest host 是 IP，token 为空，
// 走纯静态路径——保证公开行为不回归）。
func TestFileLeakScanOriginStillWorks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.git/HEAD" {
			w.Write([]byte("ref: refs/heads/master\n"))
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	s := NewFileLeakScanner()
	hits := s.ScanOrigin(context.Background(), srv.URL)
	found := false
	for _, h := range hits {
		if h.Path == "/.git/HEAD" {
			found = true
		}
	}
	if !found {
		t.Fatalf("ScanOrigin 应命中 .git/HEAD，实际: %+v", hits)
	}
}

// WAF 拦截页（阿里 WAF 对 .bak/.git 等统一回 405 全页 HTML）不得算命中——
// 非 2xx 一律跳过，内容特征再像也不补（2026-12-30 蜗牛整站误报回归）。
func TestFileLeakRejectsNon2xxWafBlockPage(t *testing.T) {
	blockPage := "<html><head><title>405 Forbidden</title></head><body><center>nginx/1.24</center>" +
		strings.Repeat("error detail padding ", 12) + "</body></html>"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/zl000q0.noexists", "/zl111q1.noexists":
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte("not found page"))
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			w.Write([]byte(blockPage))
		}
	}))
	t.Cleanup(srv.Close)

	s := NewFileLeakScanner()
	probes := append(append([]fileLeakProbe{}, fileLeakProbes...), dynamicBackupProbes("https://example.com/")...)
	hits := s.scanOriginProbes(context.Background(), srv.URL, probes)
	if len(hits) != 0 {
		t.Fatalf("405 WAF 页不应产生任何命中，实际: %+v", hits)
	}
}

// 反向护栏：同样内容以 200 直出时仍要命中——状态码闸只拦非 2xx，不误伤真泄露。
func TestFileLeakStillHitsOn200DirectServe(t *testing.T) {
	bak := "<!DOCTYPE html>\n<html><body><?php echo $v; ?>" + strings.Repeat("x", 100) + "</body></html>"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/zl000q0.noexists", "/zl111q1.noexists":
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte("not found page"))
		case "/example.bak":
			w.Write([]byte(bak))
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte("not found page"))
		}
	}))
	t.Cleanup(srv.Close)

	s := NewFileLeakScanner()
	probes := append(append([]fileLeakProbe{}, fileLeakProbes...), dynamicBackupProbes("https://example.com/")...)
	hits := s.scanOriginProbes(context.Background(), srv.URL, probes)
	found := false
	for _, h := range hits {
		if h.Path == "/example.bak" && h.StatusCode == 200 {
			found = true
		}
	}
	if !found {
		t.Fatalf("200 直出的 .bak 仍应命中，实际: %+v", hits)
	}
}

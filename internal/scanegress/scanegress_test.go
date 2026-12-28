package scanegress

import (
	"context"
	"strings"
	"testing"
)

func TestWithProxyAndProxy(t *testing.T) {
	const raw = "socks5://eu:secretpass@127.0.0.1:10800"
	ctx := WithProxy(context.Background(), raw)
	if got := Proxy(ctx); got != raw {
		t.Fatalf("应原样取回出口 URL，得到 %q", got)
	}
	// 空串 / 非法串不设
	for _, bad := range []string{"", "   ", "not a url", "://nope"} {
		if got := Proxy(WithProxy(context.Background(), bad)); got != "" {
			t.Fatalf("%q 不应被当成出口，得到 %q", bad, got)
		}
	}
	if Proxy(context.Background()) != "" || Proxy(nil) != "" {
		t.Fatal("没有出口的 ctx 应返回空串")
	}
	// 子 ctx 继承、WithValue 不影响父 ctx
	parent := context.Background()
	child := WithProxy(parent, raw)
	if Proxy(parent) != "" || Proxy(child) != raw {
		t.Fatal("出口应只在子 ctx 里")
	}
}

func TestIsSOCKS5(t *testing.T) {
	cases := map[string]bool{
		"socks5://u:p@127.0.0.1:1080": true,
		"SOCKS5://127.0.0.1:1080":     true,
		" socks5://127.0.0.1:1080 ":   true,
		"http://127.0.0.1:8080":       false,
		"socks5h://127.0.0.1:1080":    false,
		"socks5://":                   false,
		"":                            false,
	}
	for raw, want := range cases {
		if got := IsSOCKS5(raw); got != want {
			t.Errorf("IsSOCKS5(%q) = %v，期望 %v", raw, got, want)
		}
	}
}

func TestRedactStripsCredentialsOnly(t *testing.T) {
	line := "[*] Running Spray: /bin/spray -u https://example.com --proxy socks5://eu:secretpass@127.0.0.1:10800 -d wl.txt"
	got := Redact(line)
	if strings.Contains(got, "secretpass") || strings.Contains(got, "eu:") {
		t.Fatalf("凭据没抹干净: %s", got)
	}
	if !strings.Contains(got, "socks5://***:***@127.0.0.1:10800") {
		t.Fatalf("主机与端口应保留，便于排障: %s", got)
	}
	if !strings.Contains(got, "https://example.com") {
		t.Fatalf("没有凭据的 URL 不应被改写: %s", got)
	}
	if Redact("") != "" || Redact("no url here") != "no url here" {
		t.Fatal("空串与不含 URL 的文本应原样返回")
	}
}

func TestHostPort(t *testing.T) {
	cases := map[string]string{
		"socks5://eu:secretpass@127.0.0.1:10800": "socks5://127.0.0.1:10800",
		"socks5://127.0.0.1:1080":                "socks5://127.0.0.1:1080",
		"":                                       "",
		"garbage":                                "",
		"socks5://":                              "",
	}
	for raw, want := range cases {
		if got := HostPort(raw); got != want {
			t.Errorf("HostPort(%q) = %q，期望 %q", raw, got, want)
		}
	}
}

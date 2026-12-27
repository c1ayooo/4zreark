package pipeline

import (
	"context"
	"strconv"
	"testing"

	"github.com/c1ayooo/4zreark/scanner/scope"
)

// testCtx 测试用模块 ctx。
func testCtx() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	t := &testing.T{}
	_ = t
	// 测试生命周期内不需要显式 cancel：ctx 由 Background 派生，进程退出即回收。
	_ = cancel
	return ctx
}

func itoa(n int) string { return strconv.Itoa(n) }

// ── 默认关（硬规则 4） ──

func TestCollectionModuleSetExcludesWeakCred(t *testing.T) {
	ms := CollectionModuleSet()
	if ms.WeakCred {
		t.Fatal("信息收集预设不能包含弱口令验证（硬规则 4：危险能力默认关）")
	}
}

func TestDefaultPipelineConfigWeakCredOff(t *testing.T) {
	cfg := DefaultPipelineConfig()
	if cfg.WeakCred {
		t.Fatal("DefaultPipelineConfig 不得默认启用弱口令验证")
	}
}

func TestModuleSetFromScanTypesWeakPwdExplicitOnly(t *testing.T) {
	// 只有显式勾选 weak_pwd/bruteforce 才开，且只补端口依赖、不牵连漏洞扫描。
	for _, name := range []string{"weak_pwd", "weakpwd", "weak_cred", "bruteforce"} {
		ms := ModuleSetFromScanTypes([]string{name})
		if !ms.WeakCred {
			t.Fatalf("%s 应启用 WeakCred", name)
		}
		if !ms.PortScan {
			t.Fatalf("%s 应补齐端口依赖（弱口令吃端口扫描的服务端口）", name)
		}
		if ms.VulnScan {
			t.Fatalf("%s 不应顺带开启 nuclei 漏洞扫描: %+v", name, ms)
		}
		if ms.Fingerprint {
			t.Fatalf("%s 不应顺带开启指纹模块（弱口令不需要指纹）: %+v", name, ms)
		}
	}

	// 其余 scan_type 不得隐式置位。
	for _, name := range []string{"subdomain", "port_scan", "fingerprint", "vuln_scan", "crawler", "sensitive", "vhost"} {
		if ModuleSetFromScanTypes([]string{name}).WeakCred {
			t.Fatalf("%s 不允许隐式开启弱口令验证（硬规则 4）", name)
		}
	}
}

func TestApplyToWeakCred(t *testing.T) {
	cfg := &PipelineConfig{}
	ModuleSetFromScanTypes([]string{"weak_pwd"}).ApplyTo(cfg)
	if !cfg.WeakCred || !cfg.PortScan {
		t.Fatalf("ApplyTo 应写回 WeakCred/PortScan: %+v", cfg)
	}

	cfg2 := &PipelineConfig{WeakCred: true}
	ModuleSetFromScanTypes([]string{"port_scan"}).ApplyTo(cfg2)
	if cfg2.WeakCred {
		t.Fatal("显式模块列表没勾 weak_pwd 时 ApplyTo 必须关掉 WeakCred")
	}
}

// ── 服务匹配与严重度（纯函数） ──

func TestWeakCredServiceMatch(t *testing.T) {
	cases := map[string]string{
		"ssh":        "ssh",
		"SSH":        "ssh",
		"mysql":      "mysql",
		"MySQL":      "mysql",
		"redis":      "redis",
		"redis-tls":  "redis", // -tls 形态
		"mysql-tls":  "mysql",
		"http":       "",
		"https":      "",
		"ftp":        "", // FTP 保留在手动 weakpwd 通道，不进流水线
		"postgresql": "",
		"":           "",
	}
	for in, want := range cases {
		if got := weakCredService(in); got != want {
			t.Fatalf("weakCredService(%q) 应为 %q，got %q", in, want, got)
		}
	}
}

func TestWeakCredSeverity(t *testing.T) {
	cases := []struct {
		service, username, want string
	}{
		{"redis", "", "high"},
		{"ssh", "root", "high"},
		{"ssh", "admin", "high"},
		{"mysql", "root", "high"},
		{"mysql", "sa", "high"},
		{"ssh", "deploy", "medium"},
		{"mysql", "appuser", "medium"},
	}
	for _, c := range cases {
		if got := weakCredSeverity(c.service, c.username); got != c.want {
			t.Fatalf("weakCredSeverity(%s, %s) 应为 %s，got %s", c.service, c.username, c.want, got)
		}
	}
}

func TestWeakCredVulnIDAndMask(t *testing.T) {
	if got := weakCredVulnID("ssh"); got != "weakcred-ssh" {
		t.Fatalf("vulnID 应为 weakcred-ssh，got %q", got)
	}
	if got := maskCredPassword(""); got != "(no password)" {
		t.Fatalf("空口令掩码应为 (no password)，got %q", got)
	}
	if got := maskCredPassword("123456"); got != "****" {
		t.Fatalf("短口令应整体打码，got %q", got)
	}
	// 9–12 位口令必须整体打码：露出首尾 4 位只剩 1–4 位未知，掩码形同虚设。
	for _, p := range []string{"123456789", "password12", "P@ssw0rd123"} {
		if got := maskCredPassword(p); got != "****" {
			t.Fatalf("%d 位口令 %q 应整体打码，got %q", len(p), p, got)
		}
	}
	if got := maskCredPassword("longpassword123"); got != "long****d123" {
		t.Fatalf("长口令（≥13 位）应首尾保留掩码，got %q", got)
	}
}

// ── observe：目标收集与授权边界 ──

func TestWeakCredObserveCollectsTargets(t *testing.T) {
	m := NewWeakCredModule(context.Background(), nil, 2)
	m.SetScope(scope.NewWithDeny([]string{"192.0.2.10", "www.example.com"}, nil))

	inputs := []interface{}{
		PortAlive{Host: "www.example.com", IP: "192.0.2.10", Port: "22", Service: "ssh"},
		PortAlive{Host: "www.example.com", IP: "192.0.2.10", Port: "3306", Service: "mysql"},
		PortAlive{Host: "www.example.com", IP: "192.0.2.10", Port: "6379", Service: "redis"},
		PortAlive{Host: "www.example.com", IP: "192.0.2.10", Port: "80", Service: "http"}, // 不碰
		PortAlive{Host: "www.example.com", IP: "192.0.2.10", Port: "5432", Service: "pg"}, // 不碰
		PortAlive{Host: "off.example.org", IP: "192.0.2.99", Port: "22", Service: "ssh"},  // 越界
		PortAlive{Host: "www.example.com", IP: "192.0.2.10", Port: "0", Service: "ssh"},   // 非法端口
		PortAlive{Host: "www.example.com", IP: "192.0.2.10", Port: "abc", Service: "ssh"}, // 非数字
		AssetHttp{URL: "http://www.example.com/"},                                         // 非 PortAlive
		PortAlive{Host: "www.example.com", IP: "192.0.2.10", Port: "22", Service: "ssh"},  // 去重
	}
	for _, in := range inputs {
		m.observe(in)
	}
	if len(m.targets) != 3 {
		t.Fatalf("应收集 3 个目标（ssh/mysql/redis，去重、越界、非法端口排除），got %d: %v",
			len(m.targets), m.targets)
	}
	for _, tgt := range m.targets {
		if tgt.host != "www.example.com" {
			t.Fatalf("目标 host 应为授权边界内主机，got %q", tgt.host)
		}
	}
}

func TestWeakCredObserveCap(t *testing.T) {
	m := NewWeakCredModule(context.Background(), nil, 2)
	m.SetScope(scope.NewWithDeny(nil, nil)) // 空 scope 放行
	for i := 0; i < weakCredMaxTargets+10; i++ {
		m.observe(PortAlive{Host: "192.0.2.1", IP: "192.0.2.1", Port: strconv.Itoa(10000 + i), Service: "ssh"})
	}
	if len(m.targets) != weakCredMaxTargets {
		t.Fatalf("目标数应封顶 %d，got %d", weakCredMaxTargets, len(m.targets))
	}
}

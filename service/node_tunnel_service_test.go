package service

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/internal/scanegress"
	"github.com/c1ayooo/4zreark/internal/secretbox"
	"github.com/c1ayooo/4zreark/internal/testutil/socks5test"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/oid"
	"github.com/c1ayooo/4zreark/repo"

	"github.com/google/uuid"
)

// 代理型出口节点的隧道记录（c 代理型节点）——加密落库与掩码的单元测试，不连库。

const testSecretKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func withSecretKey(t *testing.T) {
	t.Helper()
	t.Setenv("ZRE_SECRET_KEY", testSecretKey)
}

func sampleSpec() *TunnelSpec {
	return &TunnelSpec{
		NodeID: "node-" + uuid.NewString(), WorkspaceID: "000000000000000000000000",
		Mode: TunnelModeEgress, TargetHost: "203.0.113.9", RelayPort: 18421, LocalPort: 10800,
		RemoteRem: "/usr/local/bin/rem",
		Key:       "abcdefghijklmnopqrstuv", Link: "tcp://abcdefghijklmnopqrstuv:@203.0.113.9:18421?wrapper=dG9rZW4",
		SocksUser: "eAbCdEfGh", SocksPass: "XyZwVuTsRqPoNmLkJiHg",
	}
}

// 封存 → 解开是一次完整的往返：敏感列全是信封串、明文不在其中；解开后与原文一致。
func TestSealAndOpenTunnelSpecRoundTrip(t *testing.T) {
	withSecretKey(t)
	spec := sampleSpec()
	rec, err := SealTunnelSpec(spec, 4242, TunnelStatus{Running: true})
	if err != nil {
		t.Fatalf("封存失败: %v", err)
	}
	for label, c := range map[string][]byte{
		"通道密钥": rec.KeyCipher, "隧道链接": rec.LinkCipher, "SOCKS 用户名": rec.SocksUserCipher, "SOCKS 口令": rec.SocksPassCipher,
	} {
		if !strings.HasPrefix(string(c), secretbox.Prefix) {
			t.Errorf("%s 不是信封串: %q", label, c)
		}
	}
	blob, _ := json.Marshal(rec)
	for _, plain := range []string{spec.Key, spec.Link, spec.SocksUser, spec.SocksPass} {
		if strings.Contains(string(blob), plain) {
			t.Errorf("封存后的记录里出现了明文 %q", plain)
		}
	}
	if rec.PID != 4242 || rec.NodeID != spec.NodeID || rec.Mode != TunnelModeEgress || rec.ProxyNodeID != 0 {
		t.Fatalf("非敏感字段应原样保留: %+v", rec)
	}
	opened, err := openTunnelRecord(rec)
	if err != nil {
		t.Fatalf("解开失败: %v", err)
	}
	if *opened != *spec {
		t.Fatalf("解开后应与原规格一致:\n got %+v\nwant %+v", opened, spec)
	}
	// 可空的敏感列（没有 LINK）落 NULL 而不是空 bytea
	spec.Link = ""
	rec2, err := SealTunnelSpec(spec, 0, TunnelStatus{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rec2.LinkCipher) != 0 {
		t.Fatalf("空链接不应产生密文: %q", rec2.LinkCipher)
	}
	if opened2, err := openTunnelRecord(rec2); err != nil || opened2.Link != "" {
		t.Fatalf("没有链接的记录解开应为空串: %v %q", err, opened2.Link)
	}
}

// 未配置主密钥：拒绝封存（ErrNodeTunnelNoKey），绝不降级成明文。
func TestSealTunnelSpecRequiresSecretKey(t *testing.T) {
	t.Setenv("ZRE_SECRET_KEY", "")
	_, err := SealTunnelSpec(sampleSpec(), 0, TunnelStatus{})
	if !errors.Is(err, ErrNodeTunnelNoKey) {
		t.Fatalf("未配置 ZRE_SECRET_KEY 应拒绝，得到 %v", err)
	}
	c, err := encryptTunnelSecret("plain", "口令")
	if err == nil || !errors.Is(err, ErrNodeTunnelNoKey) || c != nil {
		t.Fatalf("加密写路径应拒绝且不返回密文: %v %q", err, c)
	}
	// 空值不需要密钥：返回 nil（落 NULL）
	if c, err := encryptTunnelSecret("", "口令"); err != nil || c != nil {
		t.Fatalf("空值不应加密也不应报错: %v %q", err, c)
	}
}

func TestValidateTunnelSpec(t *testing.T) {
	base := sampleSpec()
	mut := func(f func(s *TunnelSpec)) *TunnelSpec { s := sampleSpec(); f(s); return s }
	cases := []struct {
		name string
		s    *TunnelSpec
		ok   bool
	}{
		{"合法出口型", base, true},
		{"空 Mode 默认出口型", mut(func(s *TunnelSpec) { s.Mode = "" }), true},
		{"空规格", nil, false},
		{"回连型不在本服务范围", mut(func(s *TunnelSpec) { s.Mode = "callback" }), false},
		{"节点 ID 带路径分隔符", mut(func(s *TunnelSpec) { s.NodeID = "../evil" }), false},
		{"节点 ID 为空", mut(func(s *TunnelSpec) { s.NodeID = "" }), false},
		{"节点 ID 超长", mut(func(s *TunnelSpec) { s.NodeID = strings.Repeat("x", 65) }), false},
		{"缺目标机地址", mut(func(s *TunnelSpec) { s.TargetHost = "" }), false},
		{"relay 端口越界", mut(func(s *TunnelSpec) { s.RelayPort = 70000 }), false},
		{"本机端口为 0", mut(func(s *TunnelSpec) { s.LocalPort = 0 }), false},
		{"缺通道密钥", mut(func(s *TunnelSpec) { s.Key = "" }), false},
		{"缺 SOCKS 用户名", mut(func(s *TunnelSpec) { s.SocksUser = "" }), false},
		{"缺 SOCKS 口令（无凭据的 SOCKS5 是开放代理）", mut(func(s *TunnelSpec) { s.SocksPass = "" }), false},
	}
	for _, tc := range cases {
		err := validateTunnelSpec(tc.s)
		if tc.ok && err != nil {
			t.Errorf("%s 应通过: %v", tc.name, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("%s 应被拒绝", tc.name)
		} else if !tc.ok && !errors.Is(err, ErrNodeTunnelInput) {
			t.Errorf("%s 应是参数错误，得到 %v", tc.name, err)
		}
	}
}

// 掩码视图：用户名只给首字符＋***，口令与 LINK 只有布尔位；整个视图的 JSON 里
// 不出现任何明文或密文。
func TestTunnelViewMasksCredentials(t *testing.T) {
	withSecretKey(t)
	spec := sampleSpec()
	rec, err := SealTunnelSpec(spec, 7, TunnelStatus{Running: true})
	if err != nil {
		t.Fatal(err)
	}
	rec.ID, rec.ProxyNodeID = 11, 22
	v := tunnelView(rec, "hk-egress", nil)
	if v.SocksUsername != "e***" {
		t.Fatalf("用户名应为掩码，得到 %q", v.SocksUsername)
	}
	if !v.HasSocksPassword || !v.HasLink {
		t.Fatal("口令与链接应只以布尔位出现且为真")
	}
	if v.ProxyNodeID != 22 || v.NodeName != "hk-egress" || v.TargetHost != spec.TargetHost || v.LocalPort != spec.LocalPort {
		t.Fatalf("非敏感字段不对: %+v", v)
	}
	blob, _ := json.Marshal(v)
	for _, secret := range []string{spec.Key, spec.Link, spec.SocksUser, spec.SocksPass, "wrapper="} {
		if strings.Contains(string(blob), secret) {
			t.Errorf("视图泄露了 %q: %s", secret, blob)
		}
	}
	// 密钥轮换后解不开：用户名显示 ***，绝不回原文
	t.Setenv("ZRE_SECRET_KEY", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
	v = tunnelView(rec, "x", nil)
	if v.SocksUsername != "***" {
		t.Fatalf("解密失败时应显示 ***，得到 %q", v.SocksUsername)
	}
	if _, err := openTunnelRecord(rec); err == nil {
		t.Fatal("换了主密钥后记录应解不开")
	}
}

// 出口 URL：含凭据，只供出网客户端与派发指令；日志形态经 scanegress.Redact 后不带凭据。
func TestTunnelSpecSocksURL(t *testing.T) {
	spec := sampleSpec()
	u := spec.socksURL()
	want := "socks5://" + spec.SocksUser + ":" + spec.SocksPass + "@127.0.0.1:10800"
	if u != want {
		t.Fatalf("出口 URL = %q，期望 %q", u, want)
	}
	if got := scanegress.Redact("via " + u); strings.Contains(got, spec.SocksPass) {
		t.Fatalf("脱敏后仍带口令: %s", got)
	}
}

// 隧道探活：经本机 SOCKS5（带凭据）连一次目标机端口；凭据错误或目标不可达都算不通。
func TestProbeTunnel(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	srv := socks5test.Start(t, "eu", "pass")
	spec := sampleSpec()
	spec.LocalPort, spec.RelayPort = srv.Port(), target.Addr().(*net.TCPAddr).Port
	spec.SocksUser, spec.SocksPass = "eu", "pass"

	ok, _, detail := probeTunnel(context.Background(), spec)
	if !ok {
		t.Fatalf("数据面通时应判定成功: %s", detail)
	}
	reqs := srv.Requests()
	if len(reqs) != 1 || reqs[0] != target.Addr().String() {
		t.Fatalf("应经 SOCKS5 连一次目标机端口，实际 %v", reqs)
	}

	// 凭据错误：握手失败
	spec.SocksPass = "wrong"
	ok, _, detail = probeTunnel(context.Background(), spec)
	if ok || !strings.Contains(detail, "经隧道连接目标机失败") {
		t.Fatalf("凭据错误应判不通: ok=%v detail=%q", ok, detail)
	}
	// 目标机端口不通（没有监听）：数据面断
	spec.SocksPass = "pass"
	spec.RelayPort = 1
	ok, _, detail = probeTunnel(context.Background(), spec)
	if ok {
		t.Fatalf("目标机端口不通应判不通: %q", detail)
	}
	// 出口没在跑
	spec.LocalPort = 1
	if ok, _, _ := probeTunnel(context.Background(), spec); ok {
		t.Fatal("出口没在跑应判不通")
	}
	// 规格缺失
	if ok, _, _ := probeTunnel(context.Background(), nil); ok {
		t.Fatal("空规格应判不通")
	}
	// 探活错误信息里不带凭据
	spec.LocalPort, spec.RelayPort = srv.Port(), 1
	_, _, detail = probeTunnel(context.Background(), spec)
	if strings.Contains(detail, spec.SocksPass) {
		t.Fatalf("探活结论泄露了口令: %s", detail)
	}
}

// 运行状态 JSON 里没有任何凭据字段：它会被接口原样返回。
func TestTunnelStatusCarriesNoCredential(t *testing.T) {
	st := TunnelStatus{Running: true, PID: 9, Restored: true, Stale: true, Note: "已脱敏",
		Probe: &TunnelProbe{OK: true, At: time.Now(), Detail: ""}}
	blob, _ := json.Marshal(st)
	for _, bad := range []string{"key", "link", "pass", "socks_user"} {
		if strings.Contains(strings.ToLower(string(blob)), bad) {
			t.Fatalf("运行状态不应含凭据类字段 %q: %s", bad, blob)
		}
	}
}

// 任务出口在执行器里的接线：派发指令下发的出口放进 ctx、任务结束清掉；任务指定了
// 出口却解析不到时带着明确原因失败（出口不可用就不让流量从本机发出）。
func TestTaskExecutorEgressWiring(t *testing.T) {
	e := NewTaskExecutor(1)
	task := &models.Task{ID: oid.NewObjectID(), Type: models.TaskTypePortScan}
	const raw = "socks5://eu:secretpass@127.0.0.1:10800"

	// 没有出口：ctx 不变
	ctx, err := e.applyTaskEgress(context.Background(), task)
	if err != nil || scanegress.Proxy(ctx) != "" {
		t.Fatalf("没有出口时不应报错也不设出口: %v", err)
	}
	// 派发指令下发：放进 ctx，口令只在内存里
	e.SetTaskEgress(task.ID.Hex(), raw)
	ctx, err = e.applyTaskEgress(context.Background(), task)
	if err != nil {
		t.Fatal(err)
	}
	if scanegress.Proxy(ctx) != raw {
		t.Fatalf("应从派发指令取到出口，得到 %q", scanegress.Proxy(ctx))
	}
	// 任务结束清掉
	e.ClearTaskEgress(task.ID.Hex())
	task.EgressID = 0
	if _, err := e.applyTaskEgress(context.Background(), task); err != nil {
		t.Fatal(err)
	}
	// 任务带 egress_id 但解析不到（数据层未初始化 / 出口已删）：明确失败
	task.EgressID = 7
	if _, err := e.applyTaskEgress(context.Background(), task); !errors.Is(err, ErrTaskEgressUnavailable) {
		t.Fatalf("出口解析不到应返回 ErrTaskEgressUnavailable，得到 %v", err)
	}
	// 空出口等于清除
	e.SetTaskEgress(task.ID.Hex(), "")
	if _, err := e.applyTaskEgress(context.Background(), task); err == nil {
		t.Fatal("空出口不应被当成可用出口")
	}
	_ = repo.ErrNotFound
}

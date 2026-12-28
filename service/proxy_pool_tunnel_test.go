package service

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/internal/secretbox"
	"github.com/c1ayooo/4zreark/repo"
)

// 代理池里隧道出口行（c 代理型节点）的来源标记与不连库的校验分支。

func TestProxyNodeViewAndBriefCarrySource(t *testing.T) {
	t.Setenv("ZRE_SECRET_KEY", testSecretKey)
	enc, err := secretbox.EncryptText("eSomeUser")
	if err != nil {
		t.Fatal(err)
	}
	encPass, err := secretbox.EncryptText("eSomePass")
	if err != nil {
		t.Fatal(err)
	}
	s := NewProxyPoolService()

	// 隧道出口行：source=tunnel、tunnel_id 透出，凭据仍只出掩码
	tun := &repo.ProxyNode{
		ID: 22, Name: "hk-egress", Type: "socks5", Host: "127.0.0.1", Port: 10800,
		UsernameCipher: []byte(enc), PasswordCipher: []byte(encPass), Source: repo.ProxyNodeSourceTunnel, TunnelID: 11, Enabled: true,
	}
	v := s.view(tun)
	if v.Source != repo.ProxyNodeSourceTunnel || v.TunnelID != 11 {
		t.Fatalf("隧道出口行的来源标记应透出: %+v", v)
	}
	if v.Username != "e***" || !v.HasPassword {
		t.Fatalf("凭据仍应只出掩码: %+v", v)
	}
	blob, _ := json.Marshal(v)
	if strings.Contains(string(blob), "eSomeUser") || strings.Contains(string(blob), "eSomePass") || strings.Contains(string(blob), "enc:v1:") {
		t.Fatalf("视图不应含明文或密文: %s", blob)
	}
	b := brief(tun)
	if b.Source != repo.ProxyNodeSourceTunnel {
		t.Fatalf("策略页的轻量清单也应带来源: %+v", b)
	}

	// 手工录入行（存量库没有 source 列值时读出空串）：视图与清单一律按 manual
	manual := &repo.ProxyNode{ID: 1, Name: "m", Type: "http", Host: "203.0.113.9", Port: 8080, Enabled: true}
	if got := s.view(manual).Source; got != repo.ProxyNodeSourceManual {
		t.Fatalf("空来源应按 manual 显示，得到 %q", got)
	}
	if got := brief(manual).Source; got != repo.ProxyNodeSourceManual {
		t.Fatalf("空来源应按 manual 显示，得到 %q", got)
	}
	if isTunnelNode(manual) || !isTunnelNode(tun) || isTunnelNode(nil) {
		t.Fatal("isTunnelNode 判定不对")
	}
}

// ExitInfo / ValidateTaskEgress 在数据层未初始化时的行为：id 非正直接判不存在 /
// 通过（不碰数据层）；id 为正时报数据层错误而不是 panic。
func TestTaskEgressLookupsWithoutDataLayer(t *testing.T) {
	s := NewProxyPoolService()
	if raw, node, err := s.ExitInfo(context.Background(), 0); raw != "" || node != nil || !errors.Is(err, ErrProxyNodeNotFound) {
		t.Fatalf("id<=0 应判不存在: %q %v %v", raw, node, err)
	}
	if name, err := s.ValidateTaskEgress(context.Background(), 0); name != "" || err != nil {
		t.Fatalf("id<=0 应直接通过: %q %v", name, err)
	}
	if _, _, err := s.ExitInfo(context.Background(), 7); err == nil {
		t.Fatal("数据层未初始化应报错")
	}
	if _, err := s.ValidateTaskEgress(context.Background(), 7); err == nil {
		t.Fatal("数据层未初始化应报错")
	}
}

// 哨兵错误可被 api 层按 errors.Is 识别。
func TestTunnelSentinelErrors(t *testing.T) {
	wrapped := wrapErr(ErrProxyNodeManaged)
	if !errors.Is(wrapped, ErrProxyNodeManaged) {
		t.Fatal("ErrProxyNodeManaged 应可被 errors.Is 识别")
	}
	if !errors.Is(&TaskEgressError{NodeID: 3}, ErrTaskEgressUnavailable) {
		t.Fatal("TaskEgressError 应归类为 ErrTaskEgressUnavailable")
	}
	if !strings.Contains((&TaskEgressError{NodeID: 3}).Error(), "#3") {
		t.Fatal("错误信息应带出口节点 id")
	}
}

func wrapErr(err error) error { return &wrapped{err} }

type wrapped struct{ error }

func (w *wrapped) Unwrap() error { return w.error }

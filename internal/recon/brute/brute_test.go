package brute

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/internal/recon/dnsres"
)

// 本包测试用一台内存 fake DNS 服务器（标准 UDP 协议，net.Resolver 直连），
// 端到端跑通 dnsres.Pool → Brute 全链路；判定规则的纯函数另有直接断言。

// dnsRule 按查询名/qtype 返回：rcode(0=NOERROR,3=NXDOMAIN)、A 记录 IP、
// CNAME 目标（空串 = 无）。
type dnsRule func(qname, qtype string) (rcode int, a, cname string)

// startFakeDNS 起一台应答任意查询的 UDP DNS 服务器，返回 host:port。
func startFakeDNS(t *testing.T, rule dnsRule) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("起 fake DNS 失败: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go serveFakeDNS(pc, rule)
	return pc.LocalAddr().String()
}

func serveFakeDNS(pc net.PacketConn, rule dnsRule) {
	buf := make([]byte, 1500)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		resp := buildFakeResponse(buf[:n], rule)
		if resp == nil {
			continue
		}
		_, _ = pc.WriteTo(resp, addr)
	}
}

// buildFakeResponse 解析 DNS 查询并按 rule 构造应答报文。
// 只认第一个 question；忽略 EDNS 附加段（不应答 OPT，Go 解析器可接受）。
func buildFakeResponse(query []byte, rule dnsRule) []byte {
	if len(query) < 12 {
		return nil
	}
	qdcount := int(binary.BigEndian.Uint16(query[4:6]))
	if qdcount < 1 {
		return nil
	}
	pos := 12
	var labels []string
	for {
		if pos >= len(query) {
			return nil
		}
		l := int(query[pos])
		if l == 0 {
			pos++
			break
		}
		if pos+1+l > len(query) {
			return nil
		}
		labels = append(labels, string(query[pos+1:pos+1+l]))
		pos += 1 + l
	}
	if pos+4 > len(query) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(query[pos : pos+2])
	question := query[12 : pos+4]
	qname := strings.ToLower(strings.Join(labels, "."))

	typeName := map[uint16]string{1: "A", 5: "CNAME", 28: "AAAA"}[qtype]
	rcode, a, cname := rule(qname, typeName)

	flags := uint16(0x8180 | rcode) // QR|RD|RA + rcode
	hdr := []byte{
		query[0], query[1], // ID
		byte(flags >> 8), byte(flags),
		0, 1, // QDCOUNT
		0, 0, // ANCOUNT 占位
		0, 0, 0, 0, // NS / AR
	}
	resp := append(hdr, question...)

	var answer []byte
	if rcode == 0 && a != "" && qtype == 1 {
		ip := net.ParseIP(a).To4()
		if ip != nil {
			answer = append(answer, 0xc0, 0x0c) // 指向 question name
			answer = append(answer, 0, 1)       // TYPE A
			answer = append(answer, 0, 1)       // CLASS IN
			answer = append(answer, 0, 0, 0, 60)
			answer = append(answer, 0, 4)
			answer = append(answer, ip...)
		}
	}
	if rcode == 0 && cname != "" && qtype == 5 {
		var wire []byte
		for _, seg := range strings.Split(cname, ".") {
			wire = append(wire, byte(len(seg)))
			wire = append(wire, seg...)
		}
		wire = append(wire, 0)
		answer = append(answer, 0xc0, 0x0c)
		answer = append(answer, 0, 5) // TYPE CNAME
		answer = append(answer, 0, 1)
		answer = append(answer, 0, 0, 0, 60)
		answer = append(answer, byte(len(wire)>>8), byte(len(wire)))
		answer = append(answer, wire...)
	}
	if len(answer) > 0 {
		binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
	}
	return append(resp, answer...)
}

// fakeZone 单域名内存 DNS 规则表：精确匹配优先，泛解析走 rule 兜底。
type fakeZone struct {
	mu     sync.Mutex
	exact  map[string]string // qname -> A 记录
	rcode  int               // 未命中时返回的 rcode
	wildIP string            // 未命中且非空时返回该 A 记录（泛解析区）
}

func (z *fakeZone) rule(qname, _ string) (int, string, string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	if ip, ok := z.exact[qname]; ok {
		return 0, ip, ""
	}
	if z.wildIP != "" {
		return 0, z.wildIP, ""
	}
	return z.rcode, "", ""
}

func newFakeZone(rcode int) *fakeZone {
	return &fakeZone{exact: map[string]string{}, rcode: rcode}
}

func TestBruteRootWildcardSkipsDictionary(t *testing.T) {
	zone := newFakeZone(0)
	zone.wildIP = "1.2.3.4"
	var queries atomic.Int32
	srv := startFakeDNS(t, func(qname, qtype string) (int, string, string) {
		queries.Add(1)
		return zone.rule(qname, qtype)
	})
	hits, stats, err := Brute(context.Background(), "example.com", Options{
		Pool: dnsresForTest(srv), QPS: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 0 || stats.Probed != 0 || !stats.Wildcard || !stats.WildcardSkipped {
		t.Fatalf("根域泛解析应 0 命中 0 候选并跳过：hits=%d stats=%+v", len(hits), stats)
	}
	if got := queries.Load(); got > 24 {
		t.Fatalf("跳过根域泛解析后仍发出大量 DNS 请求：%d", got)
	}
}

// TestBruteParentWildcardFilter 端到端：base 域无泛解析、深层 dev.example.com
// 是泛解析区 → 字典命中 dev 区全部指向泛解析 IP，父域复测应把这些噪音剔除，
// 泛解析 IP 之外的真实子域保留。
func TestBruteParentWildcardFilter(t *testing.T) {
	zone := newFakeZone(3) // 默认 NXDOMAIN
	zone.exact = map[string]string{
		"example.com":          "10.0.0.1",
		"www.example.com":      "10.0.0.2",
		"dev.example.com":      "1.2.3.4", // 泛解析区入口也解析到泛解析 IP
		"a.dev.example.com":    "1.2.3.4",
		"b.dev.example.com":    "1.2.3.4",
		"c.dev.example.com":    "1.2.3.4",
		"real.dev.example.com": "10.9.9.9", // 泛解析区里的真实子域
		"api.example.com":      "10.0.0.3",
	}
	zone.wildIP = "" // base 域随机探针 NXDOMAIN → base 无泛解析

	// dev.example.com 泛解析区：单 label 随机探针与字典命中都指向泛解析 IP，
	// 只有真实子域 real 例外。注意 Words 与内置字典合并，"dev" 在内置表里，
	// dev.example.com 本身必被命中——它的父域是 base（第 1 步已测），保留。
	srv := startFakeDNS(t, func(qname, qtype string) (int, string, string) {
		if strings.HasSuffix(qname, ".dev.example.com") {
			first := strings.TrimSuffix(qname, ".dev.example.com")
			if !strings.Contains(first, ".") && first != "real" {
				return 0, "1.2.3.4", ""
			}
		}
		return zone.rule(qname, qtype)
	})

	hits, stats, err := Brute(context.Background(), "example.com", Options{
		Words:       []string{"a.dev", "b.dev", "c.dev", "real.dev", "www", "api"},
		Pool:        dnsresForTest(srv),
		Concurrency: 8,
	})
	if err != nil {
		t.Fatalf("Brute: %v", err)
	}
	if stats.Wildcard {
		t.Fatalf("base 域无泛解析，不应判定 Wildcard")
	}
	if stats.ParentProbed != parentWildcardProbesPer {
		t.Fatalf("父域复测探针数应为 %d，got %d", parentWildcardProbesPer, stats.ParentProbed)
	}
	if stats.ParentFiltered != 3 {
		t.Fatalf("应剔除 3 条 dev 泛解析噪音（a/b/c.dev），got %d (%+v)", stats.ParentFiltered, hits)
	}
	if stats.Hits != 4 {
		t.Fatalf("最终命中应为 4（dev + real.dev + www + api），got %d: %+v", stats.Hits, hits)
	}
	for _, h := range hits {
		if strings.HasSuffix(h.Name, ".dev.example.com") && h.Name != "real.dev.example.com" {
			t.Fatalf("泛解析噪音未剔除: %s", h.Name)
		}
	}
}

// TestBruteParentKeptWhenIntersectLow 父域探针指向与命中无关的 IP（停放/独立
// 泛解析）时，交集不足 1/2，命中不剔除。
func TestBruteParentKeptWhenIntersectLow(t *testing.T) {
	zone := newFakeZone(3)
	zone.exact = map[string]string{
		"example.com":       "10.0.0.1",
		"x.dev.example.com": "10.1.1.1",
		"y.dev.example.com": "10.1.1.2",
		"z.dev.example.com": "10.1.1.3",
	}
	srv := startFakeDNS(t, func(qname, qtype string) (int, string, string) {
		if strings.HasSuffix(qname, ".dev.example.com") {
			first := strings.TrimSuffix(qname, ".dev.example.com")
			// 单 label 随机探针 → 与命中无关的停放 IP
			if !strings.Contains(first, ".") && first != "x" && first != "y" && first != "z" {
				return 0, "9.9.9.9", ""
			}
		}
		return zone.rule(qname, qtype)
	})

	hits, stats, err := Brute(context.Background(), "example.com", Options{
		Words: []string{"x.dev", "y.dev", "z.dev"}, Pool: dnsresForTest(srv), Concurrency: 8,
	})
	if err != nil {
		t.Fatalf("Brute: %v", err)
	}
	if stats.ParentFiltered != 0 {
		t.Fatalf("探针值与命中池交集为 0，不应剔除，got filtered=%d", stats.ParentFiltered)
	}
	byName := map[string]bool{}
	for _, h := range hits {
		byName[h.Name] = true
	}
	for _, want := range []string{"x.dev.example.com", "y.dev.example.com", "z.dev.example.com"} {
		if !byName[want] {
			t.Fatalf("真实命中 %s 应保留，got %+v", want, hits)
		}
	}
}

// TestClusterParents 纯函数：聚簇、minHits 过滤、base 排除、排序。
func TestClusterParents(t *testing.T) {
	hits := []Hit{
		{Name: "a.dev.example.com"},
		{Name: "b.dev.example.com"},
		{Name: "c.dev.example.com"},
		{Name: "deep.x.dev.example.com"}, // 父域 x.dev.example.com 只有 1 个命中
		{Name: "www.example.com"},        // 父域 = base，排除
		{Name: "one.label.com"},
	}
	got := clusterParents(hits, "example.com", parentWildcardMinHits)
	if len(got) != 1 || got[0] != "dev.example.com" {
		t.Fatalf("应只选出 dev.example.com，got %v", got)
	}
	// parentOf 剥最左 label；多层命中落到最近父域
	if p := parentOf("a.b.example.com"); p != "b.example.com" {
		t.Fatalf("parentOf 应剥最左 label，got %q", p)
	}
	if p := parentOf("example.com"); p != "com" {
		t.Fatalf("parentOf 两段域名剥出 com（clusterParents 里按 base 排除），got %q", p)
	}
}

// TestAllValuesIn 纯函数：全值落集判定。
func TestAllValuesIn(t *testing.T) {
	a := map[string]bool{"1.1.1.1": true}
	b := map[string]bool{"1.1.1.1": true, "2.2.2.2": true}
	if !allValuesIn(a, b) {
		t.Fatalf("a ⊆ b 应为真")
	}
	b["3.3.3.3"] = true
	delete(b, "1.1.1.1")
	if allValuesIn(a, b) {
		t.Fatalf("a ⊄ b 应为假")
	}
	if allValuesIn(map[string]bool{}, b) || allValuesIn(a, map[string]bool{}) {
		t.Fatalf("空集应返回 false（不过滤）")
	}
}

// dnsresForTest 构造指向 fake DNS 的解析池。
func dnsresForTest(server string) *dnsres.Pool {
	return dnsres.NewPool([]string{server}, 8, 2*time.Second, 1)
}

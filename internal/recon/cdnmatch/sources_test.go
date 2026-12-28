package cdnmatch

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/netip"
	"testing"
)

// 原始索引里的「厂商 → 首个合法网段」，供逐厂商断言用。
func firstPrefixPerProvider(t *testing.T) map[string][]netip.Prefix {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(embeddedSourcesGZ))
	if err != nil {
		t.Fatalf("解压嵌入索引: %v", err)
	}
	var file map[string]map[string][]string
	if err := json.NewDecoder(zr).Decode(&file); err != nil {
		t.Fatalf("解析嵌入索引: %v", err)
	}
	out := map[string][]netip.Prefix{}
	for _, providers := range file {
		for provider, cidrs := range providers {
			for _, c := range cidrs {
				if p, err := netip.ParsePrefix(c); err == nil && p.Addr().IsGlobalUnicast() {
					out[provider] = append(out[provider], p.Masked())
					break
				}
			}
		}
	}
	return out
}

// 嵌入索引必须加载成功且规模合理：解析失败时包会静默退回内置精选表
// （国内 CDN 无 IP 段），源站发现与端口跳过会一起退化——这条用例是哨兵。
func TestEmbeddedIndexLoaded(t *testing.T) {
	info := SourcesInfoOf()
	if info.Error != "" || !info.Loaded {
		t.Fatalf("嵌入索引未加载: %+v", info)
	}
	if info.Ranges < 100000 || info.Providers < 60 {
		t.Fatalf("索引规模异常: %+v", info)
	}
}

func TestEmbeddedIndexClassifiesKnownEdges(t *testing.T) {
	cases := []struct {
		ip   string
		want Result
	}{
		{"104.16.1.1", Result{EdgeType: "cdn", EdgeName: "Cloudflare"}},
		{"151.101.1.1", Result{EdgeType: "cdn", EdgeName: "Fastly"}},
		{"2606:4700::6810:84e5", Result{EdgeType: "waf", EdgeName: "Cloudflare"}},
		// 重叠段：CloudFront 段落在 AWS 云段内，取更具体的 CDN 结论
		{"13.32.0.1", Result{EdgeType: "cdn", EdgeName: "CloudFront (AWS)"}},
	}
	for _, c := range cases {
		if got := Classify("", []string{c.ip}); got != c.want {
			t.Errorf("Classify(%s) = %+v, want %+v", c.ip, got, c.want)
		}
	}
	// 不在任何网段里的地址保持「无特征」：这是源站候选的判定基础
	for _, ip := range []string{"203.0.113.10", "198.51.100.7", "192.0.2.1"} {
		if got := Classify("", []string{ip}); got != (Result{}) {
			t.Errorf("Classify(%s) 应无特征，得到 %+v", ip, got)
		}
	}
	// CNAME 仍优先于 IP：内置后缀表是最可信的信号
	if got := Classify("x.cdn.cloudflare.net", []string{"203.0.113.10"}); got.EdgeName != "Cloudflare" {
		t.Errorf("CNAME 未优先: %+v", got)
	}
}

// 逐厂商：每个厂商的首个网段起始地址都能判出结论。cdn/waf 厂商名必须
// 对上；云厂商例外——云段互相包含（如 office365 落在 Azure 大段内），
// 只断言判成 cloud，不断言厂商名。这条覆盖国内 CDN：阿里云 / 腾讯云 /
// 网宿 / 百度 / 加速乐 / 云盾等此前在 IP 段表里完全没有。
func TestEmbeddedIndexEveryProviderResolves(t *testing.T) {
	for provider, prefixes := range firstPrefixPerProvider(t) {
		for _, p := range prefixes {
			got := Classify("", []string{p.Addr().String()})
			if got.EdgeType == "" {
				t.Errorf("厂商 %s 的网段 %s 未判出任何结论", provider, p)
				continue
			}
			if got.EdgeType == "cloud" {
				continue // 云段互相包含，厂商名不唯一（见函数注释）
			}
			if got.EdgeName != providerDisplayName(provider) {
				t.Errorf("厂商 %s 的网段 %s 判成了 %+v", provider, p, got)
			}
		}
	}
	// 点名几家国内厂商，确保展示名可读
	for provider, want := range map[string]string{
		"aliyun": "阿里云 CDN", "tencent": "腾讯云 CDN/EdgeOne", "wangsu": "网宿 CDN",
		"baidu": "百度云 CDN", "jiasule": "知道创宇 加速乐", "yundun": "阿里云云盾",
	} {
		ps := firstPrefixPerProvider(t)[provider]
		if len(ps) == 0 {
			t.Fatalf("索引里找不到厂商 %s", provider)
		}
		for _, p := range ps {
			if got := Classify("", []string{p.Addr().String()}); got.EdgeName != want {
				t.Errorf("厂商 %s 网段 %s 判成 %q, want %q", provider, p, got.EdgeName, want)
			}
		}
	}
}

func gzipJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// 解析器：主机位掩码、/32、坏条目跳过、未知类别忽略、IPv6、重叠优先级。
func TestParseSourcesFixture(t *testing.T) {
	idx, err := parseSources([]byte(`{
	  "cdn":  {"alpha": ["10.0.0.0/8", "1.2.3.4/24", "bad-cidr", "2001:db8:1::/48"], "beta": ["9.9.9.9/32"]},
	  "waf":  {"alpha": ["1.2.0.0/16"]},
	  "cloud": {"gamma": ["1.0.0.0/8"]},
	  "unknown-category": {"x": ["5.5.5.0/24"]},
	  "common": {"delta": ["7.7.7.0/24"]}
	}`))
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if idx.count != 7 {
		t.Fatalf("应加载 7 段（10/8 非全球单播 + bad-cidr 跳过），得到 %d", idx.count)
	}
	// 1.2.3.0/24（主机位已掩）同时落在 alpha-cdn、alpha-waf、gamma-cloud 里：取 cdn
	if got, ok := idx.lookup(netip.MustParseAddr("1.2.3.5")); !ok || got.EdgeType != "cdn" || got.EdgeName != "Alpha" {
		t.Fatalf("重叠段应取 cdn: %+v ok=%v", got, ok)
	}
	// 1.2.9.7 只在 waf 与 cloud 里：取 waf
	if got, _ := idx.lookup(netip.MustParseAddr("1.2.9.7")); got.EdgeType != "waf" {
		t.Fatalf("waf 应优先于 cloud: %+v", got)
	}
	// 只在 cloud 里
	if got, _ := idx.lookup(netip.MustParseAddr("1.0.0.1")); got.EdgeType != "cloud" || got.EdgeName != "Gamma" {
		t.Fatalf("云段判定错误: %+v", got)
	}
	// /32 单地址与首尾地址
	for _, ip := range []string{"9.9.9.9", "2001:db8:1::", "2001:db8:1:0:ffff:ffff:ffff:ffff"} {
		if _, ok := idx.lookup(netip.MustParseAddr(ip)); !ok {
			t.Errorf("%s 应命中索引", ip)
		}
	}
	if _, ok := idx.lookup(netip.MustParseAddr("9.9.9.8")); ok {
		t.Error("/32 段不应覆盖相邻地址")
	}
	// common 按 CDN 处理
	if got, ok := idx.lookup(netip.MustParseAddr("7.7.7.7")); !ok || got.EdgeType != "cdn" {
		t.Fatalf("common 类别应按 cdn: %+v ok=%v", got, ok)
	}
	// 未知类别忽略
	if _, ok := idx.lookup(netip.MustParseAddr("5.5.5.5")); ok {
		t.Error("未知类别的网段不应入索引")
	}
	// IPv4 映射形态归一成 IPv4 判定（走 idx.lookup：classifyBySources 查的
	// 是全局嵌入索引，不是这份测试夹具）
	if got, ok := idx.lookup(netip.MustParseAddr("::ffff:1.2.3.5").Unmap()); !ok || got.EdgeType != "cdn" {
		t.Errorf("IPv4 映射地址应归一判定: %+v ok=%v", got, ok)
	}
}

func TestLoadSourcesDataReplacesAndKeepsOldOnBad(t *testing.T) {
	t.Cleanup(func() {
		if _, err := LoadSourcesDataGZ(embeddedSourcesGZ); err != nil {
			t.Errorf("恢复嵌入索引失败: %v", err)
		}
	})

	// 非全球单播段不入索引（netip.IsGlobalUnicast 排除多播/环回/链路本地）
	n, err := LoadSourcesData([]byte(`{"cdn":{"m":["224.0.0.0/4","127.0.0.0/8","169.254.0.0/16"]}}`))
	if err != nil || n != 0 {
		t.Fatalf("非全球单播段应跳过: n=%d err=%v", n, err)
	}

	// 正常替换：新索引生效
	n, err = LoadSourcesData([]byte(`{"cdn":{"fixture":["8.8.4.0/24"]}}`))
	if err != nil || n != 1 {
		t.Fatalf("替换索引: n=%d err=%v", n, err)
	}
	if got, ok := classifyBySources("8.8.4.4"); !ok || got.EdgeName != "Fixture" {
		t.Fatalf("替换后未生效: %+v ok=%v", got, ok)
	}
	// 旧索引里的地址随整体替换消失
	if _, ok := classifyBySources("104.16.1.1"); ok {
		t.Fatal("整体替换后旧索引网段不应残留")
	}

	// 坏文件：报错且旧索引保留
	if _, err := LoadSourcesData([]byte(`{not json`)); err == nil {
		t.Fatal("非法 JSON 应报错")
	}
	if _, err := LoadSourcesDataGZ([]byte("not gzip")); err == nil {
		t.Fatal("非法 gzip 应报错")
	}
	if _, ok := classifyBySources("8.8.4.4"); !ok {
		t.Fatal("坏文件不应清空已加载的索引")
	}
}

func TestDecodeStringListTolerant(t *testing.T) {
	if got := decodeStringList([]byte(`["1.2.3.0/24"]`)); len(got) != 1 || got[0] != "1.2.3.0/24" {
		t.Errorf("[]string: %v", got)
	}
	if got := decodeStringList([]byte(`[["1.2.3.0/24","ip"],["5.6.7.0/24","ip"]]`)); len(got) != 2 || got[1] != "5.6.7.0/24" {
		t.Errorf("[][]string: %v", got)
	}
	if got := decodeStringList([]byte(`"1.2.3.0/24"`)); len(got) != 1 {
		t.Errorf("string: %v", got)
	}
	if got := decodeStringList([]byte(`{"a":1}`)); got != nil {
		t.Errorf("对象形态应返回 nil: %v", got)
	}
	if got := decodeStringList(nil); got != nil {
		t.Errorf("空输入应返回 nil: %v", got)
	}
}

func TestProviderDisplayName(t *testing.T) {
	if got := providerDisplayName("cloudflare"); got != "Cloudflare" {
		t.Errorf("已知厂商: %q", got)
	}
	if got := providerDisplayName("some-new-vendor"); got != "Some new vendor" {
		t.Errorf("未知厂商应首字母大写: %q", got)
	}
	if got := providerDisplayName("  "); got != "未知厂商" {
		t.Errorf("空键: %q", got)
	}
}

func BenchmarkClassifyBySources(b *testing.B) {
	ips := []string{"104.16.1.1", "203.0.113.10", "13.32.0.1", "223.5.5.5"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Classify("", []string{ips[i%len(ips)]})
	}
}

// TestBlocksScanIgnoresCloud 扩表引入十余万云段后的行为回归哨兵：
// 云厂商 IP 不得阻断端口扫描（cdn/waf 才算边缘覆盖）。
// 当天复现的回归：skip_cdn 默认开时，云上资产会被整体跳过端口扫描。
func TestBlocksScanIgnoresCloud(t *testing.T) {
	if !BlocksScan(Result{EdgeType: "cdn"}) || !BlocksScan(Result{EdgeType: "waf"}) {
		t.Fatal("cdn/waf 应阻断扫描")
	}
	for _, et := range []string{"cloud", "", "local"} {
		if BlocksScan(Result{EdgeType: et}) {
			t.Fatalf("EdgeType=%q 不应阻断扫描", et)
		}
	}
	// 用索引里云厂商的首个网段实测：判得出 cloud，但 BlocksScan 为 false
	first := firstPrefixPerProvider(t)["aws"]
	if len(first) == 0 {
		t.Fatal("索引里找不到 aws 网段")
	}
	for _, p := range first {
		got := Classify("", []string{p.Addr().String()})
		if got.EdgeType != "cloud" {
			t.Fatalf("aws 网段 %s 应判 cloud，得到 %+v", p, got)
		}
		if BlocksScan(got) {
			t.Fatalf("云段 %s 不应阻断端口扫描", p)
		}
	}
}

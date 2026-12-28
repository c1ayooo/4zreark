package cdnmatch

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
	"sync"
)

// 外部 IP 段索引（cdncheck 的 sources_data.json，MIT，见 NOTICE）。
//
// 内置 ipTable 只是 best-effort 精选（Cloudflare/Fastly），国内 CDN 几乎
// 没有 IP 段：不在表里的 IP 一律落「无 CDN 特征」，源站发现（cdnorigin）
// 据此把大量边缘节点当成源站候选。cdncheck 由 ProjectDiscovery 维护，按
// 厂商官方公布的网段定期重编索引，覆盖阿里云 / 腾讯云 / 华为云 / 百度 /
// 网宿 / 又拍 / 加速乐 / 云盾及一批国内安全厂商（奇安信 / 深信服 / 绿盟 /
// 安恒 …）的十余万条网段。
//
// 只借数据不引库：引库会带进 retryabledns 与 PD 工具链依赖，而本包保持
// 纯 Go、零运行期外部文件的形态。索引以 gzip 嵌入（原始 2.5MB，压缩后
// 约 0.5MB；`gzip -9 -n` 保证可复现），启动时解压解析建桶。
// LoadSourcesDataGZ 支持用新索引整体替换，为后续定期同步留口；
// 数据来源、校验和与更新步骤见 data/SOURCES.md。
//
// 索引结构（三层）：类别 → 厂商 → 网段数组。
//
//	{"cdn": {"aliyun": ["1.2.3.0/24", …]}, "waf": {…}, "cloud": {…}, "common": {…}}
//
// common 是 cdncheck 归入「常被当作 CDN/反向代理使用的通用服务」的网段，
// 多为国内 CDN / 安全厂商，这里按 CDN 处理（对源站发现而言都是边缘）。

// SourcesDataPath 索引文件路径（相对本包）。
const SourcesDataPath = "data/sources_data.json.gz"

//go:embed data/sources_data.json.gz
var embeddedSourcesGZ []byte

// sourcesRange 一条外部 IP 段；provider 是 providers 表的下标（同一厂商
// 的十余万段共享一条展示信息，控制内存）。
type sourcesRange struct {
	start, end netip.Addr
	provider   uint16
}

// sourcesIndex 按首字节分桶的段表：IPv4 按首字节 256 桶，IPv6 按前两字节。
// 桶内线性扫描，天然支持跨厂商段重叠（云段常包着 CDN 段）。
type sourcesIndex struct {
	v4        [256][]sourcesRange
	v6        map[uint16][]sourcesRange
	providers []Result
	count     int
}

var (
	sourcesMu      sync.RWMutex
	sourcesIdx     *sourcesIndex
	sourcesLoadErr error
)

func init() {
	idx, err := parseSourcesGZ(embeddedSourcesGZ)
	// 嵌入索引解析失败是构建问题，不中断启动：退回内置精选表，并在
	// SourcesInfo 里暴露，供启动日志与自检发现。
	sourcesIdx, sourcesLoadErr = idx, err
}

// SourcesInfo 外部索引的加载状态（启动日志 / 自检用）。
type SourcesInfo struct {
	Loaded    bool
	Ranges    int
	Providers int
	Error     string
}

// SourcesInfoOf 返回当前索引状态。
func SourcesInfoOf() SourcesInfo {
	sourcesMu.RLock()
	defer sourcesMu.RUnlock()
	info := SourcesInfo{Loaded: sourcesIdx != nil}
	if sourcesLoadErr != nil {
		info.Error = sourcesLoadErr.Error()
	}
	if sourcesIdx != nil {
		info.Ranges = sourcesIdx.count
		info.Providers = len(sourcesIdx.providers)
	}
	return info
}

// LoadSourcesDataGZ 用一份 gzip 压缩的索引数据整体替换当前索引，返回加载
// 的段数。解析失败不替换旧索引（坏文件不致降级为空表）。
func LoadSourcesDataGZ(data []byte) (int, error) {
	idx, err := parseSourcesGZ(data)
	if err != nil {
		return 0, err
	}
	sourcesMu.Lock()
	sourcesIdx, sourcesLoadErr = idx, nil
	sourcesMu.Unlock()
	return idx.count, nil
}

// LoadSourcesData 同 LoadSourcesDataGZ，接受未压缩的索引 JSON。
func LoadSourcesData(data []byte) (int, error) {
	idx, err := parseSources(data)
	if err != nil {
		return 0, err
	}
	sourcesMu.Lock()
	sourcesIdx, sourcesLoadErr = idx, nil
	sourcesMu.Unlock()
	return idx.count, nil
}

func parseSourcesGZ(data []byte) (*sourcesIndex, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return &sourcesIndex{}, nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("cdnmatch: 索引解压失败: %w", err)
	}
	defer zr.Close()
	// 上限 64MB：嵌入索引约 2.5MB，超限即坏文件
	raw, err := io.ReadAll(io.LimitReader(zr, 64<<20))
	if err != nil {
		return nil, fmt.Errorf("cdnmatch: 索引解压失败: %w", err)
	}
	return parseSources(raw)
}

// categoryEdgeType 索引类别 → EdgeType；common 按 CDN 处理。
func categoryEdgeType(category string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(category)) {
	case "cdn", "common":
		return "cdn", true
	case "waf":
		return "waf", true
	case "cloud":
		return "cloud", true
	}
	return "", false
}

// parseSources 解析索引并建桶。整体不是 JSON 对象才算失败；坏条目逐条
// 跳过（外部数据不中断加载）。
func parseSources(data []byte) (*sourcesIndex, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return &sourcesIndex{}, nil
	}
	var file map[string]map[string]json.RawMessage
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("cdnmatch: 索引解析失败: %w", err)
	}
	idx := &sourcesIndex{}
	providerIDs := map[string]uint16{}
	for category, providers := range file {
		edgeType, ok := categoryEdgeType(category)
		if !ok {
			continue
		}
		for provider, raw := range providers {
			pid, ok := providerIDs[category+"\x00"+provider]
			if !ok {
				pid = uint16(len(idx.providers))
				if int(pid) >= 0xffff {
					continue // 厂商数封顶（索引实际不到一百家）
				}
				providerIDs[category+"\x00"+provider] = pid
				idx.providers = append(idx.providers, Result{EdgeType: edgeType, EdgeName: providerDisplayName(provider)})
			}
			for _, cidr := range decodeStringList(raw) {
				prefix, err := netip.ParsePrefix(cidr)
				if err != nil {
					continue
				}
				prefix = prefix.Masked()
				addr := prefix.Addr().Unmap()
				if !addr.IsValid() || !addr.IsGlobalUnicast() {
					continue
				}
				idx.add(sourcesRange{start: addr, end: lastAddrOf(prefix, addr), provider: pid})
			}
		}
	}
	idx.sortBuckets()
	return idx, nil
}

// decodeStringList 解码 []string；兼容 [][]string（每项首元素是网段）与
// 单个字符串。其它形态返回 nil。注意：失败的解码会留下部分填充的切片，
// 回退路径必须用全新变量，不能复用。
func decodeStringList(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		return list
	}
	list = nil
	var nested [][]string
	if err := json.Unmarshal(raw, &nested); err == nil {
		for _, it := range nested {
			if len(it) > 0 {
				list = append(list, it[0])
			}
		}
		return list
	}
	list = nil
	var one string
	if err := json.Unmarshal(raw, &one); err == nil && one != "" {
		return []string{one}
	}
	return nil
}

func (idx *sourcesIndex) add(r sourcesRange) {
	if r.start.Is4() {
		idx.v4[r.start.AsSlice()[0]] = append(idx.v4[r.start.AsSlice()[0]], r)
	} else {
		if idx.v6 == nil {
			idx.v6 = map[uint16][]sourcesRange{}
		}
		b := v6Bucket(r.start)
		idx.v6[b] = append(idx.v6[b], r)
	}
	idx.count++
}

func (idx *sourcesIndex) sortBuckets() {
	for b := range idx.v4 {
		s := idx.v4[b]
		sort.Slice(s, func(i, j int) bool { return s[i].start.Less(s[j].start) })
	}
	for b := range idx.v6 {
		s := idx.v6[b]
		sort.Slice(s, func(i, j int) bool { return s[i].start.Less(s[j].start) })
	}
}

// lookup 在桶内查 IP；重叠段按优先级 cdn > waf > cloud 取结论。
func (idx *sourcesIndex) lookup(ip netip.Addr) (Result, bool) {
	var bucket []sourcesRange
	if ip.Is4() {
		bucket = idx.v4[ip.AsSlice()[0]]
	} else if idx.v6 != nil {
		bucket = idx.v6[v6Bucket(ip)]
	}
	if len(bucket) == 0 {
		return Result{}, false
	}
	// 全桶线性比较：单桶通常几百段（最大的是 IPv4 首字节为云厂商起始段
	// 的桶，数千段），仍在微秒级；换来的是对重叠段的正确处理。
	best, found := -1, false
	for _, r := range bucket {
		// start <= ip <= end（netip.Addr 只有全序比较，没有 Between）
		if !ip.Less(r.start) && !r.end.Less(ip) {
			if !found || edgeRank(idx.providers[r.provider].EdgeType) > edgeRank(idx.providers[best].EdgeType) {
				best, found = int(r.provider), true
			}
		}
	}
	if !found {
		return Result{}, false
	}
	return idx.providers[best], true
}

func v6Bucket(addr netip.Addr) uint16 {
	b := addr.As16()
	return uint16(b[0])<<8 | uint16(b[1])
}

// lastAddrOf 前缀的末地址（按位或上主机位全 1）。
func lastAddrOf(prefix netip.Prefix, addr netip.Addr) netip.Addr {
	if prefix.Bits() >= addr.BitLen() {
		return addr
	}
	b := addr.As16()
	hostBits := addr.BitLen() - prefix.Bits()
	for i := 15; i >= 0 && hostBits > 0; i-- {
		bits := hostBits
		if bits > 8 {
			bits = 8
		}
		b[i] |= byte((1 << bits) - 1)
		hostBits -= bits
	}
	end := netip.AddrFrom16(b)
	if addr.Is4() {
		return end.Unmap()
	}
	return end
}

// edgeRank 重叠段的取用优先级：cdn > waf > cloud。
func edgeRank(edgeType string) int {
	switch edgeType {
	case "cdn":
		return 3
	case "waf":
		return 2
	case "cloud":
		return 1
	}
	return 0
}

// providerDisplayNames 厂商键 → 展示名。未收录的键按原文做首字母大写
// 处理（键名本身可读，如 cdn77）。
var providerDisplayNames = map[string]string{
	"cloudflare": "Cloudflare", "cloudfront": "CloudFront (AWS)", "fastly": "Fastly",
	"akamai": "Akamai", "google": "Google Cloud", "microsoft": "Azure", "azure": "Azure",
	"office365": "Microsoft 365", "amazon": "AWS", "aws": "AWS", "oracle": "Oracle Cloud",
	"leaseweb": "Leaseweb", "arvancloud": "ArvanCloud", "cdnetworks": "CDNetworks",
	"gcore": "Gcore", "gocache": "Gocache", "highwinds": "Highwinds", "edgecast": "Edgecast",
	"stackpath": "StackPath", "sucuri": "Sucuri", "imperva": "Imperva", "incapsula": "Imperva Incapsula",
	"f5": "F5 Distributed Cloud", "zscaler": "Zscaler", "qrator": "Qrator", "kinx": "KINX",
	"lgtelecom": "LG U+", "skbroadband": "SK Broadband", "cafe24": "Cafe24", "gabia": "Gabia",
	"hostway": "Hostway", "ktcloud": "KT Cloud", "navercloud": "Naver Cloud", "nhncloud": "NHN Cloud",
	"aliyun": "阿里云 CDN", "alibaba": "阿里云", "alicloud": "阿里云", "alibabacloud": "阿里云",
	"yundun": "阿里云云盾", "tencent": "腾讯云 CDN/EdgeOne", "myqcloud": "腾讯云", "tencentcloud": "腾讯云",
	"huawei": "华为云 CDN", "huawei-waf": "华为云 WAF", "hwclouds": "华为云", "baidu": "百度云 CDN",
	"wangsu": "网宿 CDN", "chinanetcenter": "网宿 CDN", "upyun": "又拍云 CDN", "qiniu": "七牛云 CDN",
	"360-cdn": "360 CDN", "qihoo-360-cdn": "奇虎 360 CDN", "qianxin-360-cdn": "奇安信 360 CDN",
	"qianxin": "奇安信网神", "jiasule": "知道创宇 加速乐", "bytedance": "火山引擎 CDN",
	"volcengine": "火山引擎 CDN", "jdcloud": "京东云 CDN", "jcloud": "京东云 CDN",
	"dbappsecurity": "安恒信息", "dnion": "帝联 CDN", "wangdi": "网堤", "sangfor": "深信服",
	"baishan": "白山云", "nsfocus": "绿盟", "legendsec": "网御星云", "cndns": "CNDNS",
	"15cdn": "15CDN", "bluedon": "蓝盾", "digitalocean": "DigitalOcean", "hetzner": "Hetzner",
	"linode": "Linode", "ovh": "OVHcloud", "vultr": "Vultr", "choopa": "Vultr",
}

func providerDisplayName(key string) string {
	k := strings.ToLower(strings.TrimSpace(key))
	if name, ok := providerDisplayNames[k]; ok {
		return name
	}
	if k == "" {
		return "未知厂商"
	}
	return strings.ToUpper(k[:1]) + strings.ReplaceAll(k[1:], "-", " ")
}

// classifyBySources 在外部索引里查一个 IP 字符串。
func classifyBySources(ipStr string) (Result, bool) {
	sourcesMu.RLock()
	idx := sourcesIdx
	sourcesMu.RUnlock()
	if idx == nil {
		return Result{}, false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return Result{}, false
	}
	return idx.lookup(addr.Unmap())
}

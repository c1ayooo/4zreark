package service

import (
	"context"
	"crypto/md5"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/recon/spacemap"
	"github.com/c1ayooo/4zreark/internal/recon/spacemap/certquery"
	"github.com/c1ayooo/4zreark/internal/recon/spacemap/icpquery"
	"github.com/c1ayooo/4zreark/internal/safehttp"
	"github.com/c1ayooo/4zreark/repo"

	"golang.org/x/net/idna"
	"log"
)

// 种子展开：把 seed(kind,value,capability) 变成可复现的 []TargetInput。
//
// P0 只做静态展开：domain（项目内已归并站点）、cidr（网段切分）、dict（字典拼接）。
// company / repo / app 需要外部数据源，静态模式下明确返回 warning，不静默空跑；
// live 展开在 P1 接入，当前同样只返回未接入提示。
//
// preview 与计划执行共用本文件，保证「预览看到什么，批次就展开什么」。

const (
	SeedMaxTargets        = 5000
	SeedPreviewSampleSize = 200
)

// ErrSeedValidation 表示种子参数不合法，调用方应返回 400。
var ErrSeedValidation = errors.New("种子参数不合法")

func invalidSeed(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrSeedValidation, fmt.Sprintf(format, args...))
}

var validSeedKinds = map[string]bool{
	"domain": true, "cidr": true, "company": true, "cert": true,
	"repo": true, "app": true, "dict": true,
}

type SeedPreviewRequest struct {
	ProjectID  int64          `json:"project_id"`
	Kind       string         `json:"kind"`
	Value      string         `json:"value"`
	Capability map[string]any `json:"capability"`
	Live       bool           `json:"live"`
}

type SeedExpandResult struct {
	Kind            string             `json:"kind"`
	NormalizedValue string             `json:"normalized_value"`
	Mode            string             `json:"mode"`
	Source          string             `json:"source"`
	Total           int                `json:"total"`
	Shown           int                `json:"shown"`
	Truncated       bool               `json:"truncated"`
	Targets         []repo.TargetInput `json:"targets"`
	Warnings        []string           `json:"warnings"`
	EmptyReason     string             `json:"empty_reason,omitempty"`
}

// PreviewSeed 是 POST /api/seeds/preview 的入口：只展开，不落库、不探测目标。
func (s *CycleService) PreviewSeed(ctx context.Context, req SeedPreviewRequest) (*SeedExpandResult, error) {
	if req.ProjectID <= 0 {
		return nil, invalidSeed("project_id 必填")
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if !validSeedKinds[kind] {
		return nil, invalidSeed("kind 只支持 domain / cidr / company / cert / repo / app / dict")
	}
	if strings.TrimSpace(req.Value) == "" {
		return nil, invalidSeed("种子值必填")
	}
	seed := &repo.Seed{
		ProjectID:  req.ProjectID,
		Kind:       kind,
		Value:      req.Value,
		Capability: req.Capability,
		Enabled:    true,
	}
	return s.ExpandSeed(ctx, seed, req.Live, SeedMaxTargets, SeedPreviewSampleSize)
}

// ExpandSeed 对单个种子做展开。maxTargets 是硬上限，sampleLimit 是返回样本上限。
func (s *CycleService) ExpandSeed(ctx context.Context, seed *repo.Seed, live bool, maxTargets, sampleLimit int) (*SeedExpandResult, error) {
	if seed == nil {
		return nil, invalidSeed("缺少种子")
	}
	if maxTargets <= 0 || maxTargets > SeedMaxTargets {
		maxTargets = SeedMaxTargets
	}
	if sampleLimit <= 0 || sampleLimit > maxTargets {
		sampleLimit = maxTargets
	}

	kind := strings.ToLower(strings.TrimSpace(seed.Kind))
	if !validSeedKinds[kind] {
		return nil, invalidSeed("kind 只支持 domain / cidr / company / cert / repo / app / dict")
	}
	value := strings.TrimSpace(seed.Value)
	if value == "" {
		return nil, invalidSeed("种子值必填")
	}

	mode := "static"
	if live {
		mode = "live"
	}
	result := &SeedExpandResult{
		Kind:     kind,
		Mode:     mode,
		Source:   kind,
		Targets:  []repo.TargetInput{},
		Warnings: []string{},
	}

	var (
		targets  []repo.TargetInput
		warnings []string
		emptyWhy string
		err      error
	)

	switch kind {
	case "domain":
		normalized, nerr := normalizeDomainValue(value)
		if nerr != nil {
			return nil, nerr
		}
		result.NormalizedValue = normalized
		if live {
			targets, warnings, err = s.expandDomainLive(ctx, seed.ProjectID, normalized, seed.Capability, maxTargets)
		} else {
			targets, warnings, err = s.expandDomain(ctx, seed.ProjectID, normalized, maxTargets)
		}
		if len(targets) == 0 && err == nil {
			emptyWhy = "domain_no_targets"
		}

	case "cidr":
		targets, warnings, err = expandCIDR(value, seed.Capability, maxTargets)
		if err == nil {
			if _, network, cerr := net.ParseCIDR(value); cerr == nil {
				result.NormalizedValue = network.String()
			}
		}

	case "dict":
		normalized, nerr := normalizeDomainValue(value)
		if nerr != nil {
			return nil, nerr
		}
		result.NormalizedValue = normalized
		targets, warnings, err = s.expandDict(ctx, normalized, seed.Capability, maxTargets)
		if len(targets) == 0 && err == nil {
			emptyWhy = "dictionary_empty"
		}

	case "company":
		normalized := strings.TrimSpace(value)
		result.NormalizedValue = normalized
		if !live {
			warnings = append(warnings, "company 种子的展开需要外部 live 数据源；请打开 live 后再试")
			emptyWhy = "company_live_source_required"
			break
		}
		targets, warnings, err = s.expandCompanyLive(ctx, seed.ProjectID, normalized, seed.Capability, maxTargets)
		if len(targets) == 0 && err == nil {
			emptyWhy = "company_no_domains"
		}

	case "cert":
		normalized := certquery.NormalizeOrg(value)
		if normalized == "" {
			return nil, invalidSeed("证书组织名过短或为空（至少 3 个字符）")
		}
		result.NormalizedValue = normalized
		if !live {
			warnings = append(warnings, "cert 种子的展开需要外部 live 数据源；请打开 live 后再试")
			emptyWhy = "cert_live_source_required"
			break
		}
		targets, warnings, err = s.expandCertLive(ctx, seed.ProjectID, normalized, seed.Capability, maxTargets)
		if len(targets) == 0 && err == nil {
			emptyWhy = "cert_no_domains"
		}

	case "repo":
		normalized := strings.TrimSpace(value)
		result.NormalizedValue = normalized
		if !live {
			warnings = append(warnings, "repo 种子的展开需要外部 live 数据源；请打开 live 后再试")
			emptyWhy = "repo_live_source_required"
			break
		}
		targets, warnings, err = s.expandRepoLive(ctx, seed.ProjectID, normalized, seed.Capability, maxTargets)
		if len(targets) == 0 && err == nil {
			emptyWhy = "repo_no_domains"
		}

	case "app":
		normalized := strings.TrimSpace(value)
		result.NormalizedValue = normalized
		if !live {
			warnings = append(warnings, "app 种子的展开需要 App Store 元数据（live）；请打开 live 后再试")
			emptyWhy = "app_live_source_required"
			break
		}
		targets, warnings, err = s.expandAppLive(ctx, seed.ProjectID, normalized, seed.Capability, maxTargets)
		if len(targets) == 0 && err == nil {
			emptyWhy = "app_no_domains"
		}
	}

	if err != nil {
		return nil, err
	}

	// 种子级 probe=false：只收集目标清单，不向目标发探测请求。
	if probe, ok := seed.Capability["probe"].(bool); ok && !probe {
		for i := range targets {
			if targets[i].Capability == nil {
				targets[i].Capability = map[string]any{}
			}
			targets[i].Capability["probe"] = false
		}
	}

	finalTargets, total, capWarnings := finalizeSeedTargets(targets, maxTargets)
	warnings = append(warnings, capWarnings...)
	shown := total
	if shown > sampleLimit {
		shown = sampleLimit
		result.Truncated = true
	}
	result.Targets = finalTargets[:shown]
	result.Total = total
	result.Shown = shown
	result.Warnings = append(result.Warnings, warnings...)
	if total == 0 {
		result.EmptyReason = emptyWhy
	}
	return result, nil
}

// finalizeSeedTargets 去重、稳定排序、按硬上限截断。
func finalizeSeedTargets(in []repo.TargetInput, maxTargets int) ([]repo.TargetInput, int, []string) {
	warnings := []string{}
	seen := make(map[string]bool, len(in))
	out := make([]repo.TargetInput, 0, len(in))
	for _, t := range in {
		if t.Host == "" || t.Port <= 0 {
			continue
		}
		key := t.Host + "\x00" + strconv.Itoa(t.Port)
		if seen[key] {
			continue
		}
		seen[key] = true
		if t.Capability == nil {
			t.Capability = map[string]any{"probe": true}
		}
		out = append(out, t)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].Port < out[j].Port
	})
	if len(out) > maxTargets {
		warnings = append(warnings, fmt.Sprintf(
			"展开目标 %d 个，超过上限 %d，已截断", len(out), maxTargets))
		out = out[:maxTargets]
	}
	return out, len(out), warnings
}

// expandDomain：项目内已归并站点的入口优先；一个站点都没有时回落根域 443。
func (s *CycleService) expandDomain(ctx context.Context, projectID int64, value string, maxTargets int) ([]repo.TargetInput, []string, error) {
	root, err := normalizeDomainValue(value)
	if err != nil {
		return nil, nil, err
	}
	r := repo.Default()
	if r == nil {
		return nil, nil, errors.New("数据层未初始化")
	}
	warnings := []string{}
	targets, err := r.AssetTargetsForDomain(ctx, projectID, root, maxTargets)
	if err != nil {
		return nil, nil, err
	}
	if len(targets) == 0 {
		warnings = append(warnings, fmt.Sprintf(
			"资产组内还没有 %s 的站点，本次只展开根域 443", root))
		targets = []repo.TargetInput{{
			Host:       root,
			Port:       443,
			Capability: map[string]any{"probe": true, "source": "seed_fallback"},
		}}
	}
	return targets, warnings, nil
}

// normalizeDomainValue 处理 scheme/端口/尾点/大小写/IDN，产出可落库的 ASCII 域名。
func normalizeDomainValue(raw string) (string, error) {
	v := strings.TrimSpace(strings.ToLower(raw))
	if v == "" {
		return "", invalidSeed("域名必填")
	}
	if strings.Contains(v, "://") {
		u, err := url.Parse(v)
		if err != nil || u.Hostname() == "" {
			return "", invalidSeed("域名不合法: %s", raw)
		}
		v = u.Hostname()
	}
	if i := strings.Index(v, "/"); i >= 0 {
		v = v[:i]
	}
	v = strings.TrimSuffix(v, ".")
	if host, _, err := net.SplitHostPort(v); err == nil {
		v = host
	}
	if net.ParseIP(v) != nil {
		return v, nil
	}
	ascii, err := idna.Lookup.ToASCII(v)
	if err != nil {
		return "", invalidSeed("域名不合法: %s", raw)
	}
	if !isValidDomainName(ascii) {
		return "", invalidSeed("域名不合法: %s", raw)
	}
	return ascii, nil
}

func isValidDomainName(v string) bool {
	if len(v) == 0 || len(v) > 253 || strings.HasPrefix(v, ".") || strings.HasSuffix(v, ".") {
		return false
	}
	labels := strings.Split(v, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func expandCIDR(value string, capability map[string]any, maxTargets int) ([]repo.TargetInput, []string, error) {
	ip, network, err := net.ParseCIDR(strings.TrimSpace(value))
	if err != nil {
		return nil, nil, invalidSeed("CIDR 不合法: %v", err)
	}
	v4 := ip.To4()
	if v4 == nil {
		return nil, nil, invalidSeed("暂不支持 IPv6 网段")
	}
	ones, bits := network.Mask.Size()
	if bits != 32 {
		return nil, nil, invalidSeed("暂不支持 IPv6 网段")
	}
	if ones < 16 {
		return nil, nil, invalidSeed("网段过大（最小 /16），请先收窄范围")
	}
	ports, err := capabilityPorts(capability["ports"], []int{80, 443})
	if err != nil {
		return nil, nil, err
	}

	warnings := []string{}
	maxHosts := maxTargets / len(ports)
	if maxHosts < 1 {
		maxHosts = 1
	}
	if n := capabilityInt(capability["max_hosts"]); n > 0 && n < maxHosts {
		maxHosts = n
	}

	base := binary.BigEndian.Uint32(network.IP.To4())
	hostCount := uint64(1) << uint(32-ones)
	var first, last uint64
	if hostCount <= 2 {
		first, last = 0, hostCount-1
		warnings = append(warnings, fmt.Sprintf("/%d 按 RFC 3021 取全部地址", ones))
	} else {
		first, last = 1, hostCount-2
		warnings = append(warnings, "已跳过网络地址与广播地址")
	}
	usable := last - first + 1
	if usable > uint64(maxHosts) {
		warnings = append(warnings, fmt.Sprintf(
			"可用主机 %d 个，超过本次上限 %d，已截断", usable, maxHosts))
		usable = uint64(maxHosts)
	}

	out := make([]repo.TargetInput, 0, int(usable)*len(ports))
	for i := uint64(0); i < usable; i++ {
		ipVal := base + uint32(first+i)
		host := net.IPv4(byte(ipVal>>24), byte(ipVal>>16), byte(ipVal>>8), byte(ipVal)).String()
		for _, port := range ports {
			out = append(out, repo.TargetInput{
				Host:       host,
				Port:       port,
				Capability: map[string]any{"probe": true, "source": "cidr"},
			})
		}
	}
	return out, warnings, nil
}

// expandDomainLive 用测绘引擎按域名反查资产，叠加项目内已有站点，再统一展开。
// 无数据源/无结果时回落到静态展开，保证计划不会因为外部源故障完全空跑。
func (s *CycleService) expandDomainLive(ctx context.Context, projectID int64, root string, capability map[string]any, maxTargets int) ([]repo.TargetInput, []string, error) {
	// 泛解析根域一票否决（2026-12-29）：引擎反查与静态展开对泛解析根只会产出
	// 无主垃圾；放行空结果与警告，调用方按「无数据」正常继续。
	if IsWildcardRoot(ctx, root) {
		log.Printf("[SeedExpand] 泛解析根域 %s 已否决，跳过展开", root)
		return nil, []string{"泛解析根域已否决，跳过展开"}, nil
	}
	keys := companyEngineKeys(ctx)
	engines := capabilityStrings(capability["engines"])
	if len(engines) == 0 {
		// zoomeye 2026-12-28 加入默认清单（用户配了 key 却被静默跳过）；未配置
		// key 的引擎在下面按「未配置 API Key」跳过，清单放宽没有查询开销。
		engines = []string{"quake", "fofa", "hunter", "zoomeye"}
	}
	warnings := []string{}
	domains := map[string]bool{root: true}
	used := []string{}
	// icon 反查结果单独收集：撞图可能命中不同主体的资产，不属于当前项目种子
	// 的授权边界，不能并入 domains 自动展开下发扫描；只进候选池等人工确认。
	iconDomains := map[string]bool{}

	queryCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	for _, raw := range engines {
		engine := strings.ToLower(strings.TrimSpace(raw))
		if !spacemap.ValidProvider(engine) {
			warnings = append(warnings, fmt.Sprintf("引擎 %s 不是受支持的测绘引擎，已跳过", engine))
			continue
		}
		if strings.TrimSpace(keys[engine]) == "" {
			warnings = append(warnings, fmt.Sprintf("引擎 %s 未配置 API Key，已跳过", engine))
			continue
		}
		rows, err := companySearchRows(queryCtx, keys, engine, spacemap.DomainQuery(engine, root), 100)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("引擎 %s 查询失败：%v", engine, err))
			continue
		}
		used = append(used, engine)
		for _, row := range rows {
			for _, d := range icpquery.DomainsFromRow(engine, row) {
				domains[d] = true
			}
		}
	}

	// favicon 反查（P2.3 默认关闭）：同图标的资产往往在不同根域名/业务线下——
	// 这是域名反查覆盖不到的面（新收购、独立站、云上漏网资产）。但撞图也会
	// 把无关主体拉进来，是巡航误报的主要来源之一，默认关；config
	// discovery.icon_reverse_lookup / ZRE_DISCOVERY_ICON_REVERSE 显式开启才跑。
	// 只用项目内聚类 >= 2 站的 icon（业务前端而非杂项），且只用第一个配了
	// Key 的引擎，控制按天配额。
	if discoveryIconReverseEnabled() {
		iconFPs := s.projectIconFingerprints(ctx, projectID, 3)
		if len(iconFPs) > 0 {
			iconUsed := ""
			for _, raw := range engines {
				engine := strings.ToLower(strings.TrimSpace(raw))
				if iconUsed != "" || !spacemap.ValidProvider(engine) || strings.TrimSpace(keys[engine]) == "" {
					continue
				}
				hits := 0
				for _, fp := range iconFPs {
					q := spacemap.IconQuery(engine, fp.mmh3, fp.md5)
					if q == "" {
						continue
					}
					rows, qerr := companySearchRows(queryCtx, keys, engine, q, 100)
					if qerr != nil {
						warnings = append(warnings, fmt.Sprintf("icon 反查失败（%s %s）：%v", engine, q, qerr))
						continue
					}
					hits++
					for _, row := range rows {
						for _, d := range icpquery.DomainsFromRow(engine, row) {
							if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
								iconDomains[d] = true
							}
						}
					}
				}
				if hits > 0 {
					iconUsed = engine
				}
			}
			if iconUsed != "" {
				warnings = append(warnings, fmt.Sprintf("icon 反查: %d 个同图标指纹（引擎 %s）", len(iconFPs), iconUsed))
			}
		}
	}

	// icon 反查候选入池：只写 asset_candidates（source=icon_expand）等人工确认，
	// 不参与本轮自动展开。已属于本轮展开集合的域名不重复入池。
	if len(iconDomains) > 0 {
		newCount, candidateErr := recordIconReverseCandidates(ctx, projectID, iconDomains, domains)
		if candidateErr != nil {
			warnings = append(warnings, fmt.Sprintf("icon 反查候选入池失败：%v", candidateErr))
		} else {
			warnings = append(warnings, fmt.Sprintf("icon 反查 %d 个域名写入候选池（已存在/本轮已展开的不计，新增 %d 个），需人工确认后才会进入资产域", len(iconDomains), newCount))
		}
	}

	// 引擎行根域过滤（P2.4）：ICP 关联域与 icon 反查会带出与本项目种子无关
	// 的根域（同公司其他主体 / 撞图资产）。按启用 domain 种子做后缀白名单，
	// 越界域名丢弃并计数——种子就是授权边界，白名单外的不展开也不进候选。
	if scope := engineDomainScope(ctx, projectID); len(scope) > 0 {
		dropped := 0
		for d := range domains {
			if d == root || withinDomainScope(d, scope) {
				continue
			}
			delete(domains, d)
			dropped++
		}
		if dropped > 0 {
			warnings = append(warnings, fmt.Sprintf("引擎结果按种子根域过滤：丢弃 %d 个越界域名", dropped))
		}
	}

	if len(used) == 0 {
		// 引擎全不可用：不再静默回落，改用本地探测兜底——DNS 解析 + 443/80 探活
		// + 证书 SAN / 页面同域链接提取，把根域的一小圈邻居找出来。
		warnings = append(warnings, "测绘引擎全部不可用（未配置 Key 或额度耗尽），改用本地探测兜底")
		probeDomains, probeWarnings := s.probeDomainNeighbors(ctx, root)
		warnings = append(warnings, probeWarnings...)
		if len(probeDomains) > 1 {
			list := make([]string, 0, len(probeDomains))
			for d := range probeDomains {
				list = append(list, d)
			}
			sort.Strings(list)
			targets, targetWarnings := s.expandDomainList(ctx, projectID, list, "domain_local_probe", maxTargets)
			warnings = append(warnings, targetWarnings...)
			warnings = append(warnings, fmt.Sprintf("本地探测发现 %d 个同域主机，展开 %d 个目标", len(list), len(targets)))
			return targets, warnings, nil
		}
		warnings = append(warnings, "本地探测未发现存活服务或同域邻居")
		targets, staticWarnings, err := s.expandDomain(ctx, projectID, root, maxTargets)
		warnings = append(warnings, staticWarnings...)
		return targets, warnings, err
	}

	list := make([]string, 0, len(domains))
	for d := range domains {
		list = append(list, d)
	}
	sort.Strings(list)
	limit := capabilityInt(capability["max_domains"])
	if limit <= 0 {
		limit = 300
	}
	if limit > 500 {
		limit = 500
	}
	if len(list) > limit {
		warnings = append(warnings, fmt.Sprintf("反查域名 %d 个，超过上限 %d，已截断", len(list), limit))
		list = list[:limit]
	}

	targets, targetWarnings := s.expandDomainList(ctx, projectID, list, "domain_live", maxTargets)
	warnings = append(warnings, targetWarnings...)
	warnings = append(warnings, fmt.Sprintf(
		"从 %s 反查 %d 个域名，展开 %d 个目标", strings.Join(used, ", "), len(list), len(targets)))
	return targets, warnings, nil
}

// recordIconReverseCandidates 把同图标反查到、但不属于当前授权域的直接域名
// 写入发现候选池（kind=domain, source=icon_expand）。返回实际新增条数；
// 数据层未初始化时静默跳过（与 engineDomainScope 同口径）。
func recordIconReverseCandidates(ctx context.Context, projectID int64, iconDomains, expanded map[string]bool) (int64, error) {
	r := repo.Default()
	if r == nil || len(iconDomains) == 0 {
		return 0, nil
	}
	known, err := r.KnownSiteHosts(ctx, projectID)
	if err != nil {
		return 0, err
	}
	knownSet := make(map[string]bool, len(known))
	for _, h := range known {
		knownSet[strings.ToLower(strings.TrimSpace(h))] = true
	}
	items := make([]repo.AssetCandidate, 0, len(iconDomains))
	for d := range iconDomains {
		if expanded[d] || knownSet[d] || strings.ContainsAny(d, " /\\@") {
			continue
		}
		items = append(items, repo.AssetCandidate{
			Kind: "domain", Value: d, Source: "icon_expand", Confidence: 50,
		})
	}
	if len(items) == 0 {
		return 0, nil
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Value < items[j].Value })
	return r.AssetCandidates().UpsertCandidates(ctx, projectID, items)
}

// discoveryIconReverseEnabled favicon 反查开关：env ZRE_DISCOVERY_ICON_REVERSE
// 单项覆盖 > config discovery.icon_reverse_lookup > 默认关闭（误报修复 P2.3）。
func discoveryIconReverseEnabled() bool {
	if v := os.Getenv("ZRE_DISCOVERY_ICON_REVERSE"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	if cfg := config.Loaded(); cfg != nil {
		return cfg.Discovery.IconReverseLookup
	}
	return false
}

// engineDomainScope 取本项目启用 domain 种子的归一值集合，作为引擎反查结果
// 的后缀白名单。没有启用种子时返回 nil——调用方跳过过滤，不误伤。
func engineDomainScope(ctx context.Context, projectID int64) []string {
	r := repo.Default()
	if r == nil {
		return nil
	}
	seeds, err := r.Seeds().ListSeeds(ctx, projectID)
	if err != nil {
		return nil
	}
	set := make([]string, 0, len(seeds))
	seen := map[string]bool{}
	for _, seed := range seeds {
		if !seed.Enabled || seed.Kind != "domain" {
			continue
		}
		v := normalizeDiscoverDomain(seed.Value)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		set = append(set, v)
	}
	return set
}

// withinDomainScope 后缀白名单匹配：d 等于某条种子值，或是其子域。
func withinDomainScope(d string, scope []string) bool {
	for _, s := range scope {
		if d == s || strings.HasSuffix(d, "."+s) {
			return true
		}
	}
	return false
}

// probeDomainNeighbors 引擎不可用时的本地探测：DNS 解析确认存活，再从
// TLS 证书 SAN 和 443/80 页面里提取同根域主机。只做被动读和单次请求，
// 慢速原则下每个种子最多两个 HTTP 请求。
func (s *CycleService) probeDomainNeighbors(ctx context.Context, root string) (map[string]bool, []string) {
	warnings := []string{}
	domains := map[string]bool{root: true}

	lookupCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupHost(lookupCtx, root)
	if err != nil || len(ips) == 0 {
		warnings = append(warnings, fmt.Sprintf("本地探测: %s DNS 解析失败", root))
		return domains, warnings
	}
	warnings = append(warnings, fmt.Sprintf("本地探测: %s 解析到 %d 个 IP", root, len(ips)))

	scheme, body, sanHosts, err := probeHTTPAndCert(ctx, root)
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("本地探测: %s 443/80 均不可达（%v）", root, err))
		return domains, warnings
	}
	warnings = append(warnings, fmt.Sprintf("本地探测: %s %s 存活，证书 SAN %d 个", root, scheme, len(sanHosts)))

	rootLower := strings.ToLower(strings.TrimSuffix(root, "."))
	for _, h := range sanHosts {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" || strings.HasSuffix(h, "."+rootLower) || h == rootLower {
			if h != "" {
				domains[h] = true
			}
		}
	}
	// 页面同域链接：正则抓取 body 里的同根域主机名（href/src/裸字符串都算）
	hostRe := regexp.MustCompile(`(?i)([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+` + regexp.QuoteMeta(rootLower))
	for _, h := range hostRe.FindAllString(body, -1) {
		h = strings.ToLower(strings.TrimSuffix(h, "."))
		if len(h) <= len(rootLower)+1 {
			continue
		}
		domains[h] = true
	}
	return domains, warnings
}

// probeHTTPAndCert 探活 443 → 80：TLS 握手顺带取证书 SAN，再 GET 一份首页 body。
func probeHTTPAndCert(ctx context.Context, host string) (scheme, body string, sanHosts []string, err error) {
	// 审计 M3：连接级 SSRF 校验挂在 Dialer.Control（ModeScan：内网资产合法，
	// loopback/云元数据禁）——TLS 拨号与 HTTP 拨号都经它，逐跳生效。
	dialer := &net.Dialer{
		Timeout: 6 * time.Second,
		Control: safehttp.NewDialer(safehttp.ModeScan, 6*time.Second).Control,
	}
	tlsDial := func() (*tls.Conn, error) {
		return tls.DialWithDialer(dialer, "tcp", host+":443", &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         host,
		})
	}
	if conn, derr := tlsDial(); derr == nil {
		state := conn.ConnectionState()
		for _, cert := range state.PeerCertificates {
			sanHosts = append(sanHosts, cert.DNSNames...)
			break
		}
		conn.Close()
		scheme = "https"
	} else {
		// 443 不通回落 80；证书 SAN 拿不到就算了
		scheme = "http"
	}

	client := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DialContext:       dialer.DialContext,
			DisableKeepAlives: true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	// 审计 M17：每个 scheme 至多尝试一次，不再自递归——443 握手通但 GET 持续
	// 失败的恶意目标曾造成无界递归（连接/调用栈/请求量失控）。每次重试前检查
	// 取消状态，响应体读完立即关闭。
	schemes := []string{scheme}
	if scheme == "https" {
		schemes = append(schemes, "http")
	}
	var lastErr error
	for _, sc := range schemes {
		if cerr := ctx.Err(); cerr != nil {
			return "", "", sanHosts, cerr
		}
		reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		req, rerr := http.NewRequestWithContext(reqCtx, http.MethodGet, sc+"://"+host, nil)
		if rerr != nil {
			cancel()
			return "", "", sanHosts, rerr
		}
		req.Header.Set("User-Agent", "4zreark-collect/1.0")
		resp, herr := client.Do(req)
		if herr != nil {
			cancel()
			lastErr = herr
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
		resp.Body.Close()
		cancel()
		return sc, string(b), sanHosts, nil
	}
	return "", "", sanHosts, lastErr
}

func (s *CycleService) expandDict(ctx context.Context, value string, capability map[string]any, maxTargets int) ([]repo.TargetInput, []string, error) {
	base, err := normalizeDomainValue(value)
	if err != nil {
		return nil, nil, err
	}
	ids := capabilityStrings(capability["dictionary_ids"])
	if len(ids) == 0 {
		return nil, nil, invalidSeed("dict 种子必须提供 capability.dictionary_ids")
	}
	ports, err := capabilityPorts(capability["ports"], []int{443})
	if err != nil {
		return nil, nil, err
	}
	maxPerPort := maxTargets / len(ports)
	if maxPerPort < 1 {
		maxPerPort = 1
	}

	r := repo.Default()
	if r == nil {
		return nil, nil, errors.New("数据层未初始化")
	}
	dicts := r.Dictionaries()

	warnings := []string{}
	out := make([]repo.TargetInput, 0, maxTargets)
	for _, port := range ports {
		out = append(out, repo.TargetInput{
			Host:       base,
			Port:       port,
			Capability: map[string]any{"probe": true, "source": "dict_base"},
		})
	}

	seen := map[string]bool{base: true}
	wordBudget := maxPerPort - 1
	if wordBudget < 0 {
		wordBudget = 0
	}
	truncated := false
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if !repo.ValidID(id) {
			return nil, nil, invalidSeed("字典 ID 不合法: %s", id)
		}
		if _, err := dicts.GetByID(ctx, id); err != nil {
			if errors.Is(err, repo.ErrNotFound) {
				return nil, nil, invalidSeed("字典不存在: %s", id)
			}
			return nil, nil, err
		}
		entries, err := dicts.ListEntriesForExpand(ctx, id, wordBudget+1)
		if err != nil {
			return nil, nil, err
		}
		if len(entries) == 0 {
			warnings = append(warnings, fmt.Sprintf("字典 %s 没有词条", id))
			continue
		}
		invalidWords := 0
		for _, entry := range entries {
			if len(out) >= maxTargets {
				truncated = true
				break
			}
			word := strings.ToLower(strings.TrimSpace(entry))
			if !isValidDictLabel(word) {
				invalidWords++
				continue
			}
			host := word + "." + base
			if seen[host] {
				continue
			}
			seen[host] = true
			for _, port := range ports {
				if len(out) >= maxTargets {
					truncated = true
					break
				}
				out = append(out, repo.TargetInput{
					Host:       host,
					Port:       port,
					Capability: map[string]any{"probe": true, "source": "dict"},
				})
			}
		}
		if invalidWords > 0 {
			warnings = append(warnings, fmt.Sprintf(
				"字典 %s 有 %d 个非单标签词条已跳过", id, invalidWords))
		}
		if truncated {
			warnings = append(warnings, "字典展开超过目标上限，已截断")
			break
		}
	}
	return out, warnings, nil
}

func isValidDictLabel(v string) bool {
	if v == "" || len(v) > 63 {
		return false
	}
	for _, r := range v {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			continue
		}
		return false
	}
	return v[0] != '-' && v[len(v)-1] != '-'
}

// 允许单测替换的测绘引擎访问点；生产实现直接复用 spacemap 客户端。
var (
	companyEngineKeys = func(ctx context.Context) map[string]string {
		return NewSourceService().EngineKeys(ctx)
	}
	companySearchRows = func(ctx context.Context, keys map[string]string, engine, query string, limit int) ([]map[string]any, error) {
		// 按天额度闸门（master 侧调用点统一在这里把关：公司反查与证书反查共用）
		if budget := GetEngineBudgetService(); budget.CanAccount() && !budget.AllowMasterQuery(ctx, engine) {
			return nil, fmt.Errorf("引擎 %s 今日查询额度已用尽（治理面板可调整限额）", engine)
		}
		client := spacemap.NewClient()
		client.KeyResolver = func(provider string) string {
			return keys[strings.ToLower(strings.TrimSpace(provider))]
		}
		_, rows, _, err := client.SearchEngineAssets(ctx, engine, query, limit, 1)
		// 无论成败都消耗一次额度（上游按请求计费）
		GetEngineBudgetService().Consume(ctx, engine, 1)
		return rows, err
	}
)

func (s *CycleService) expandDomainForCompany(ctx context.Context, projectID int64, domain string, maxTargets int) ([]repo.TargetInput, []string, error) {
	if s.expandDomainHook != nil {
		return s.expandDomainHook(ctx, projectID, domain, maxTargets)
	}
	return s.expandDomain(ctx, projectID, domain, maxTargets)
}

// expandCompanyLive 用官方 ICP / 测绘引擎按「主办单位」反查域名，再把域名展开成目标。
// 只接受 live 模式；数据源不可用或引擎报错时返回 warning，不静默失败。
func (s *CycleService) expandCompanyLive(ctx context.Context, projectID int64, company string, capability map[string]any, maxTargets int) ([]repo.TargetInput, []string, error) {
	if company == "" {
		return nil, nil, invalidSeed("公司名必填")
	}
	keys := companyEngineKeys(ctx)

	engines := capabilityStrings(capability["engines"])
	if len(engines) == 0 {
		if len(keys) == 0 {
			// 没有测绘引擎 Key 时默认走官方备案查询，开箱可用。
			engines = []string{"icp_official"}
		} else {
			engines = []string{"fofa", "hunter"}
		}
	}
	limit := capabilityInt(capability["max_domains"])
	if limit <= 0 {
		limit = 200
	}
	if limit > 500 {
		limit = 500
	}

	// 官方 ICP 单页约 15–20s，最多取 2 页；总超时放宽到 90s。
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	warnings := []string{}
	domains := map[string]bool{}
	usedEngines := []string{}
	for _, raw := range engines {
		engine := strings.ToLower(strings.TrimSpace(raw))
		if isOfficialICPEngine(engine) {
			filings, total, qerr := DefaultICPService().QueryDirect(ctx, company, 1, 40, 2)
			if qerr != nil {
				warnings = append(warnings, fmt.Sprintf("官方 ICP 查询失败：%v", qerr))
				continue
			}
			usedEngines = append(usedEngines, "icp_official")
			for _, f := range filings {
				if d := strings.ToLower(strings.TrimSpace(f.Domain)); d != "" {
					domains[d] = true
				}
			}
			if total > len(filings) {
				warnings = append(warnings, fmt.Sprintf(
					"官方 ICP 共有 %d 条备案，本次仅取前 %d 条（限速保护）", total, len(filings)))
			}
			continue
		}
		query, ok := icpquery.QueryFor(engine, icpquery.KindCompany, company)
		if !ok {
			warnings = append(warnings, fmt.Sprintf("引擎 %s 不支持按主办单位反查，已跳过", engine))
			continue
		}
		if strings.TrimSpace(keys[engine]) == "" {
			warnings = append(warnings, fmt.Sprintf("引擎 %s 未配置 API Key，已跳过", engine))
			continue
		}
		rows, err := companySearchRows(ctx, keys, engine, query, 100)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("引擎 %s 查询失败：%v", engine, err))
			continue
		}
		usedEngines = append(usedEngines, engine)
		for _, row := range rows {
			for _, d := range icpquery.DomainsFromRow(engine, row) {
				domains[d] = true
			}
		}
	}
	if len(usedEngines) == 0 {
		warnings = append(warnings, "没有可用的 live 数据源，未产生目标")
		return nil, warnings, nil
	}
	if len(domains) == 0 {
		warnings = append(warnings, "引擎没有返回域名，请检查公司名、API Key 与配额")
		return nil, warnings, nil
	}

	list := make([]string, 0, len(domains))
	for d := range domains {
		list = append(list, d)
	}
	sort.Strings(list)
	if len(list) > limit {
		warnings = append(warnings, fmt.Sprintf(
			"引擎返回 %d 个域名，超过上限 %d，已截断", len(list), limit))
		list = list[:limit]
	}

	out, targetWarnings := s.expandDomainList(ctx, projectID, list, "company", maxTargets)
	warnings = append(warnings, targetWarnings...)
	warnings = append(warnings, fmt.Sprintf(
		"从 %s 展开 %d 个域名", strings.Join(usedEngines, ", "), len(list)))
	return out, warnings, nil
}

// expandDomainList 把一组域名逐个展开成目标，统一打上 via 标记。
// expandCertLive 按证书组织名（O=）反查资产：certquery 注册表适配五引擎语法，
// 行内域名提取复用 icpquery 的引擎行适配（cert→icp→company 三角互证设计）。
// 默认只用精确匹配引擎（fofa/hunter/shodan）；quake/zoomeye 是证书全文匹配、
// 噪音高，仅在 capability.engines 显式指定时启用。
func (s *CycleService) expandCertLive(ctx context.Context, projectID int64, org string, capability map[string]any, maxTargets int) ([]repo.TargetInput, []string, error) {
	if org == "" {
		return nil, nil, invalidSeed("证书组织名必填")
	}
	keys := companyEngineKeys(ctx)

	engines := capabilityStrings(capability["engines"])
	if len(engines) == 0 {
		engines = certquery.ExactEngines()
	}
	limit := capabilityInt(capability["max_domains"])
	if limit <= 0 {
		limit = 200
	}
	if limit > 500 {
		limit = 500
	}

	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	warnings := []string{}
	domains := map[string]bool{}
	usedEngines := []string{}
	for _, raw := range engines {
		engine := strings.ToLower(strings.TrimSpace(raw))
		query, ok := certquery.QueryFor(engine, org)
		if !ok {
			warnings = append(warnings, fmt.Sprintf("引擎 %s 不支持按证书组织反查，已跳过", engine))
			continue
		}
		if strings.TrimSpace(keys[engine]) == "" {
			warnings = append(warnings, fmt.Sprintf("引擎 %s 未配置 API Key，已跳过", engine))
			continue
		}
		rows, err := companySearchRows(ctx, keys, engine, query, 100)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("引擎 %s 查询失败：%v", engine, err))
			continue
		}
		usedEngines = append(usedEngines, engine)
		for _, row := range rows {
			for _, d := range icpquery.DomainsFromRow(engine, row) {
				domains[d] = true
			}
		}
	}
	if len(usedEngines) == 0 {
		warnings = append(warnings, "没有可用的 live 数据源，未产生目标")
		return nil, warnings, nil
	}
	if len(domains) == 0 {
		warnings = append(warnings, "引擎没有返回域名，请检查组织名（需与证书 Subject O= 完全一致）、API Key 与配额")
		return nil, warnings, nil
	}

	list := make([]string, 0, len(domains))
	for d := range domains {
		list = append(list, d)
	}
	sort.Strings(list)
	if len(list) > limit {
		warnings = append(warnings, fmt.Sprintf(
			"引擎返回 %d 个域名，超过上限 %d，已截断", len(list), limit))
		list = list[:limit]
	}

	out, targetWarnings := s.expandDomainList(ctx, projectID, list, "cert", maxTargets)
	warnings = append(warnings, targetWarnings...)
	warnings = append(warnings, fmt.Sprintf(
		"从 %s 按证书组织展开 %d 个域名", strings.Join(usedEngines, ", "), len(list)))
	return out, warnings, nil
}

func (s *CycleService) expandDomainList(ctx context.Context, projectID int64, domains []string, via string, maxTargets int) ([]repo.TargetInput, []string) {
	warnings := []string{}
	out := make([]repo.TargetInput, 0, len(domains))
	for _, domain := range domains {
		if len(out) >= maxTargets {
			warnings = append(warnings, "展开目标超过总数上限，已截断")
			break
		}
		root, err := normalizeDomainValue(domain)
		if err != nil {
			continue
		}
		remaining := maxTargets - len(out)
		targets, _, err := s.expandDomainForCompany(ctx, projectID, root, remaining)
		if err != nil {
			continue
		}
		for _, t := range targets {
			if t.Capability == nil {
				t.Capability = map[string]any{"probe": true}
			}
			t.Capability["via"] = via
			out = append(out, t)
		}
	}
	return out, warnings
}

func capabilityPorts(v any, def []int) ([]int, error) {
	if v == nil {
		return def, nil
	}
	raw := []int{}
	switch x := v.(type) {
	case []int:
		raw = append(raw, x...)
	case []string:
		for _, s := range x {
			n, err := strconv.Atoi(strings.TrimSpace(s))
			if err != nil {
				return nil, invalidSeed("端口不合法: %s", s)
			}
			raw = append(raw, n)
		}
	case []any:
		for _, item := range x {
			n := capabilityInt(item)
			if n <= 0 {
				return nil, invalidSeed("端口不合法: %v", item)
			}
			raw = append(raw, n)
		}
	default:
		if n := capabilityInt(x); n > 0 {
			raw = append(raw, n)
		}
	}
	if len(raw) == 0 {
		return nil, invalidSeed("capability.ports 不能为空")
	}
	seen := map[int]bool{}
	out := make([]int, 0, len(raw))
	for _, p := range raw {
		if p < 1 || p > 65535 {
			return nil, invalidSeed("端口需在 1..65535，收到 %d", p)
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

func capabilityInt(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}

// officialICPEngine 官方工信部备案查询的引擎别名（capability.engines 里可用）。
var officialICPEngine = map[string]bool{
	"icp_official": true, "miit": true, "icp": true, "official": true,
}

func isOfficialICPEngine(engine string) bool { return officialICPEngine[engine] }

func capabilityStrings(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		if strings.TrimSpace(x) == "" {
			return nil
		}
		return []string{x}
	default:
		return nil
	}
}

// iconFP 一次 favicon 反查用的指纹对：mmh3（fofa 口径）+ md5（quake/hunter/zoomeye 口径）。
type iconFP struct {
	mmh3 int64
	md5  string
}

// projectIconFingerprints 项目内 favicon 聚类（同 mmh3 >= 2 站，即业务前端而非杂项）
// 的 topN 指纹。md5 从 asset_icons 原始数据现算。
func (s *CycleService) projectIconFingerprints(ctx context.Context, projectID int64, limit int) []iconFP {
	// 无 DB 环境（worker 单测/节点进程）直接跳过：favicon 反查是增值面，不是主链路。
	if repo.Default() == nil {
		return nil
	}
	rows, err := repo.Default().Pool().Query(ctx, `
select s.icon_mmh3, ai.data
from sites s join asset_icons ai on ai.sha256 = s.icon_sha256
where s.project_id = $1 and s.icon_mmh3 is not null`, projectID)
	if err != nil {
		return nil
	}
	defer rows.Close()

	byIcon := map[int64][][]byte{}
	for rows.Next() {
		var mmh3 int64
		var data []byte
		if err := rows.Scan(&mmh3, &data); err != nil || len(data) == 0 {
			continue
		}
		byIcon[mmh3] = append(byIcon[mmh3], data)
	}
	if len(byIcon) == 0 {
		return nil
	}

	type cluster struct {
		mmh3  int64
		count int
		data  []byte
	}
	var clusters []cluster
	for mmh3, datas := range byIcon {
		if len(datas) >= 2 {
			clusters = append(clusters, cluster{mmh3: mmh3, count: len(datas), data: datas[0]})
		}
	}
	sort.Slice(clusters, func(i, j int) bool { return clusters[i].count > clusters[j].count })
	if len(clusters) > limit {
		clusters = clusters[:limit]
	}
	out := make([]iconFP, 0, len(clusters))
	for _, c := range clusters {
		sum := md5.Sum(c.data)
		out = append(out, iconFP{mmh3: c.mmh3, md5: hex.EncodeToString(sum[:])})
	}
	return out
}

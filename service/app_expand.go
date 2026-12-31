package service

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/internal/useragent"
	"github.com/c1ayooo/4zreark/repo"
)

// App 种子 live 展开（App Store 元数据）：
//
//	App Store 链接 / 数字 ID / 应用名 → itunes.apple.com search/lookup
//	→ 开发者官网域名（sellerUrl）→ 复用域名展开；官网为空时用开发者企业名（sellerName）复用企业反查。
//
// 只调用固定主机 itunes.apple.com（GET 只读）；Android 包名 / Google Play 暂未接入公开稳定的
// 应用元数据接口，返回 warning 而不是静默空目标。

const (
	appStoreMaxResults = 5
	appStoreTimeout    = 45 * time.Second
)

type appleAppMeta struct {
	Name         string `json:"trackName"`
	SellerName   string `json:"sellerName"`
	SellerURL    string `json:"sellerUrl"`
	BundleID     string `json:"bundleId"`
	TrackViewURL string `json:"trackViewUrl"`
}

var (
	appStoreSearch = fetchAppleAppSearch
	appStoreLookup = fetchAppleAppLookup

	appleAppIDPattern     = regexp.MustCompile(`id(\d{6,})`)
	appleNumericIDPattern = regexp.MustCompile(`^\d{6,}$`)
	androidPackagePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*){2,}$`)
)

// parseAppSeedInput 识别种子输入：返回 apple id 或搜索关键词；Android 标记 unsupported。
func parseAppSeedInput(raw string) (id, keyword string, unsupported bool) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", "", false
	}
	lower := strings.ToLower(v)
	if appleNumericIDPattern.MatchString(v) {
		return v, "", false
	}
	if strings.Contains(lower, "apps.apple.com") || strings.Contains(lower, "itunes.apple.com") {
		if m := appleAppIDPattern.FindStringSubmatch(v); len(m) == 2 {
			return m[1], "", false
		}
		return "", "", false
	}
	if strings.Contains(lower, "play.google.com") || androidPackagePattern.MatchString(v) {
		return "", "", true
	}
	return "", v, false
}

func fetchAppleAppSearch(ctx context.Context, keyword string, limit int) ([]appleAppMeta, error) {
	if limit <= 0 || limit > 10 {
		limit = appStoreMaxResults
	}
	endpoint := "https://itunes.apple.com/search?term=" + url.QueryEscape(keyword) +
		"&entity=software&country=cn&limit=" + strconv.Itoa(limit)
	return fetchAppleAppMetaList(ctx, endpoint)
}

func fetchAppleAppLookup(ctx context.Context, id string) ([]appleAppMeta, error) {
	endpoint := "https://itunes.apple.com/lookup?id=" + url.QueryEscape(id) + "&country=cn"
	return fetchAppleAppMetaList(ctx, endpoint)
}

func fetchAppleAppMetaList(ctx context.Context, endpoint string) ([]appleAppMeta, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	useragent.Apply(req)
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("App Store HTTP %d", resp.StatusCode)
	}
	var payload struct {
		ResultCount int            `json:"resultCount"`
		Results     []appleAppMeta `json:"results"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&payload); err != nil {
		return nil, err
	}
	return payload.Results, nil
}

// appDomainsFromSellerURL 从开发者官网 URL 提取可展开的域名。
func appDomainsFromSellerURL(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	host := strings.ToLower(strings.TrimPrefix(u.Hostname(), "www."))
	if host == "" || !strings.Contains(host, ".") {
		return nil
	}
	if strings.HasSuffix(host, "apple.com") || strings.HasSuffix(host, "icloud.com") {
		return nil
	}
	if _, err := normalizeDomainValue(host); err != nil {
		return nil
	}
	return []string{host}
}

// expandAppLive 用 App Store 元数据展开 app 种子。
func (s *CycleService) expandAppLive(ctx context.Context, projectID int64, raw string, capability map[string]any, maxTargets int) ([]repo.TargetInput, []string, error) {
	warnings := []string{}
	id, keyword, unsupported := parseAppSeedInput(raw)
	if unsupported {
		warnings = append(warnings, "Android 应用（包名 / Google Play）暂不支持自动展开：需商店元数据或本地 APK 解析，当前版本仅支持 Apple App Store 链接 / 数字 ID / 应用名")
		return nil, warnings, nil
	}
	if id == "" && keyword == "" {
		return nil, warnings, invalidSeed("无法识别 App 种子：支持 App Store 链接、数字 ID 或应用名")
	}
	ctx, cancel := context.WithTimeout(ctx, appStoreTimeout)
	defer cancel()

	var (
		metas []appleAppMeta
		err   error
	)
	if id != "" {
		metas, err = appStoreLookup(ctx, id)
	} else {
		metas, err = appStoreSearch(ctx, keyword, appStoreMaxResults)
	}
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("查询 App Store 失败：%v", err))
		return nil, warnings, nil
	}
	if len(metas) == 0 {
		warnings = append(warnings, "App Store 未找到匹配的应用")
		return nil, warnings, nil
	}

	domains := make([]string, 0, len(metas))
	seenDomain := map[string]bool{}
	for _, m := range metas {
		if m.Name != "" {
			warnings = append(warnings, fmt.Sprintf("App Store 匹配应用「%s」（开发者：%s，bundle: %s）",
				m.Name, m.SellerName, m.BundleID))
		}
		for _, d := range appDomainsFromSellerURL(m.SellerURL) {
			if seenDomain[d] {
				continue
			}
			seenDomain[d] = true
			domains = append(domains, d)
		}
	}
	sort.Strings(domains)
	if len(domains) > 0 {
		targets, more := s.expandDomainList(ctx, projectID, domains, "app", maxTargets)
		warnings = append(warnings, more...)
		if len(targets) > 0 {
			warnings = append(warnings, fmt.Sprintf("从 App Store 开发者官网提取 %d 个域名", len(domains)))
			return targets, warnings, nil
		}
		warnings = append(warnings, "开发者官网域名未展开出可用目标")
	}

	// 官网域名不可用时，用开发者企业名复用企业反查（ICP / 测绘引擎）。
	seenSeller := map[string]bool{}
	for _, m := range metas {
		seller := strings.TrimSpace(m.SellerName)
		if seller == "" || seenSeller[seller] {
			continue
		}
		seenSeller[seller] = true
		targets, more, cerr := s.expandCompanyLive(ctx, projectID, seller, capability, maxTargets)
		warnings = append(warnings, more...)
		if cerr != nil {
			warnings = append(warnings, fmt.Sprintf("按 App 开发者「%s」企业反查失败：%v", seller, cerr))
			continue
		}
		if len(targets) > 0 {
			warnings = append(warnings, fmt.Sprintf("未取到开发者官网域名，改按 App 开发者「%s」企业反查", seller))
			return targets, warnings, nil
		}
	}
	warnings = append(warnings, "App Store 元数据未展开出可用域名（开发者官网为空且企业反查无结果）")
	return nil, warnings, nil
}

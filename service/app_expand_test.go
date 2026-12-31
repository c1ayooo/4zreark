package service

import (
	"context"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/repo"
)

func TestParseAppSeedInput(t *testing.T) {
	cases := []struct {
		in          string
		id          string
		keyword     string
		unsupported bool
	}{
		{"123456789", "123456789", "", false},
		{"https://apps.apple.com/cn/app/example/id123456789", "123456789", "", false},
		{"https://itunes.apple.com/app/id987654321?mt=8", "987654321", "", false},
		{"示例应用", "", "示例应用", false},
		{"com.example.app", "", "", true},
		{"https://play.google.com/store/apps/details?id=com.example.app", "", "", true},
	}
	for _, c := range cases {
		id, keyword, unsupported := parseAppSeedInput(c.in)
		if id != c.id || keyword != c.keyword || unsupported != c.unsupported {
			t.Fatalf("parseAppSeedInput(%q)=(%q,%q,%v)，期望 (%q,%q,%v)",
				c.in, id, keyword, unsupported, c.id, c.keyword, c.unsupported)
		}
	}
}

func TestExpandAppLiveUsesSellerURL(t *testing.T) {
	oldSearch, oldLookup := appStoreSearch, appStoreLookup
	defer func() { appStoreSearch, appStoreLookup = oldSearch, oldLookup }()

	appStoreSearch = func(_ context.Context, keyword string, _ int) ([]appleAppMeta, error) {
		if keyword != "示例应用" {
			t.Fatalf("搜索词不符: %q", keyword)
		}
		return []appleAppMeta{
			{Name: "示例应用", SellerName: "示例科技有限公司", SellerURL: "https://www.acme-test.com/home", BundleID: "com.acme.app"},
		}, nil
	}
	appStoreLookup = func(context.Context, string) ([]appleAppMeta, error) {
		t.Fatal("lookup should not be called for a keyword seed")
		return nil, nil
	}
	svc := NewCycleService()
	svc.expandDomainHook = func(_ context.Context, _ int64, domain string, _ int) ([]repo.TargetInput, []string, error) {
		return []repo.TargetInput{{Host: domain, Port: 443}}, nil, nil
	}
	res, err := svc.ExpandSeed(context.Background(), &repo.Seed{
		ProjectID: 1, Kind: "app", Value: "示例应用", Enabled: true,
	}, true, 100, 100)
	if err != nil {
		t.Fatal(err)
	}
	if res.Total != 1 || len(res.Targets) == 0 || res.Targets[0].Host != "acme-test.com" {
		t.Fatalf("targets = %+v，期望 acme-test.com", res.Targets)
	}
	if res.Targets[0].Capability["via"] != "app" {
		t.Fatalf("capability via 应为 app: %+v", res.Targets[0].Capability)
	}
	if !strings.Contains(strings.Join(res.Warnings, " "), "示例应用") {
		t.Fatalf("warnings 应包含 App Store 匹配信息: %v", res.Warnings)
	}
}

func TestExpandAppLiveFallbackToSellerCompany(t *testing.T) {
	oldSearch, oldLookup := appStoreSearch, appStoreLookup
	oldKeys, oldRows := companyEngineKeys, companySearchRows
	defer func() {
		appStoreSearch, appStoreLookup = oldSearch, oldLookup
		companyEngineKeys, companySearchRows = oldKeys, oldRows
	}()

	appStoreSearch = func(context.Context, string, int) ([]appleAppMeta, error) {
		t.Fatal("search should not be called for numeric app id")
		return nil, nil
	}
	appStoreLookup = func(_ context.Context, id string) ([]appleAppMeta, error) {
		if id != "123456789" {
			t.Fatalf("lookup id 不符: %q", id)
		}
		return []appleAppMeta{
			{Name: "示例应用", SellerName: "示例科技有限公司", SellerURL: "", BundleID: "com.acme.app"},
		}, nil
	}
	companyEngineKeys = func(context.Context) map[string]string {
		return map[string]string{"fofa": "test-key"}
	}
	companySearchRows = func(_ context.Context, _ map[string]string, _ string, query string, _ int) ([]map[string]any, error) {
		if !strings.Contains(query, "示例科技有限公司") {
			t.Fatalf("query 缺少开发者企业名: %q", query)
		}
		return []map[string]any{{"domain": "appco-test.com"}}, nil
	}
	svc := NewCycleService()
	svc.expandDomainHook = func(_ context.Context, _ int64, domain string, _ int) ([]repo.TargetInput, []string, error) {
		return []repo.TargetInput{{Host: domain, Port: 443}}, nil, nil
	}
	res, err := svc.ExpandSeed(context.Background(), &repo.Seed{
		ProjectID: 1, Kind: "app", Value: "https://apps.apple.com/cn/app/example/id123456789",
		Capability: map[string]any{"live": true, "engines": []any{"fofa"}}, Enabled: true,
	}, true, 100, 100)
	if err != nil {
		t.Fatal(err)
	}
	if res.Total != 1 || len(res.Targets) == 0 || res.Targets[0].Host != "appco-test.com" {
		t.Fatalf("targets = %+v，期望企业反查得到 appco-test.com", res.Targets)
	}
	if res.Targets[0].Capability["via"] != "company" {
		t.Fatalf("capability via 应为 company: %+v", res.Targets[0].Capability)
	}
}

func TestExpandAppLiveAndroidUnsupported(t *testing.T) {
	svc := NewCycleService()
	targets, warnings, err := svc.expandAppLive(context.Background(), 1, "com.example.app", nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 0 {
		t.Fatalf("Android 包名当前应不产出目标: %+v", targets)
	}
	if !strings.Contains(strings.Join(warnings, " "), "Android") {
		t.Fatalf("warnings 应说明 Android 暂不支持: %v", warnings)
	}
}

package repo

import "testing"

// watchHitColumns 与 scanWatchHitRow 的扫描顺序必须严格一致（10 列）。
// user_id / site_id / project_id 可空：NULL 应分别落空串（系统级）与 0。
func TestScanWatchHitRowColumnOrder(t *testing.T) {
	h, err := scanWatchHitRow(func(dest ...any) error {
		if len(dest) != 10 {
			t.Fatalf("scanWatchHitRow 列数 = %d，期望 10", len(dest))
		}
		*(dest[0].(*int64)) = 5
		*(dest[1].(*string)) = "u24hex0000000000000000"
		*(dest[2].(*int64)) = 42
		*(dest[3].(*string)) = "word"
		*(dest[4].(*string)) = "yonyou"
		*(dest[5].(*string)) = "用友"
		*(dest[8].(*string)) = "命中词条「用友」"
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if h.ID != 5 || h.UserID != "u24hex0000000000000000" || h.IntelID != 42 {
		t.Fatalf("前 3 列错位: %+v", h)
	}
	if h.MatchType != "word" || h.Slug != "yonyou" || h.Word != "用友" || h.Evidence != "命中词条「用友」" {
		t.Fatalf("词库命中列错位: %+v", h)
	}
	if h.SiteID != 0 || h.ProjectID != 0 {
		t.Fatalf("词库命中 site/project 应为 0: %d %d", h.SiteID, h.ProjectID)
	}
}

// 系统级资产命中：user_id NULL → 空串；site_id 带出站点。
func TestScanWatchHitRowSystemAssetHit(t *testing.T) {
	h, err := scanWatchHitRow(func(dest ...any) error {
		*(dest[1].(*string)) = ""
		*(dest[3].(*string)) = "asset"
		*(dest[6].(*int64)) = 8080
		*(dest[7].(*int64)) = 3
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if h.UserID != "" || h.MatchType != "asset" || h.SiteID != 8080 || h.ProjectID != 3 {
		t.Fatalf("系统级资产命中错位: %+v", h)
	}
}

// watchGroupColumns 与 scanWatchGroupRow 的扫描顺序必须严格一致（7 列）。
func TestScanWatchGroupRowColumnOrder(t *testing.T) {
	g, err := scanWatchGroupRow(func(dest ...any) error {
		if len(dest) != 7 {
			t.Fatalf("scanWatchGroupRow 列数 = %d，期望 7", len(dest))
		}
		*(dest[0].(*int64)) = 1
		*(dest[1].(*string)) = "yonyou"
		*(dest[2].(*string)) = "用友全系 ERP / OA"
		*(dest[3].(*string)) = "国产 OA / ERP"
		*(dest[4].(*string)) = "/oa /erp /nccloud"
		*(dest[5].(*bool)) = true
		*(dest[6].(*int)) = 10
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if g.ID != 1 || g.Slug != "yonyou" || g.Name != "用友全系 ERP / OA" ||
		g.Category != "国产 OA / ERP" || g.PathLabel != "/oa /erp /nccloud" || !g.Core || g.Sort != 10 {
		t.Fatalf("内置分组列错位: %+v", g)
	}
}

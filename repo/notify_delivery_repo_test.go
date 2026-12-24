package repo

import (
	"testing"
	"time"
)

// notifyDeliveryColumns 与 scanNotifyDeliveryRow 的扫描顺序必须严格一致（10 列）。
// rule_name 来自 JOIN sub_rules；config_id 可空；delivered_at 可空。
func TestScanNotifyDeliveryRowColumnOrder(t *testing.T) {
	delivered := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	row, err := scanNotifyDeliveryRow(func(dest ...any) error {
		if len(dest) != 10 {
			t.Fatalf("scanNotifyDeliveryRow 列数 = %d，期望 10", len(dest))
		}
		*(dest[0].(*int64)) = 11
		*(dest[1].(*int64)) = 3
		*(dest[2].(*string)) = "高危推送"
		*(dest[3].(*int64)) = 900
		*(dest[4].(*int64)) = 6
		*(dest[5].(*string)) = "rule:3:intel:900:config:6"
		*(dest[6].(*string)) = "sent"
		*(dest[7].(*string)) = ""
		*(dest[8].(**time.Time)) = &delivered
		*(dest[9].(*time.Time)) = delivered
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if row.ID != 11 || row.RuleID != 3 || row.RuleName != "高危推送" || row.IntelID != 900 {
		t.Fatalf("前 4 列错位: %+v", row)
	}
	if row.ConfigID != 6 || row.DedupKey != "rule:3:intel:900:config:6" || row.Status != "sent" {
		t.Fatalf("dedup/status 列错位: %+v", row)
	}
	if row.DeliveredAt.IsZero() || !row.CreatedAt.Equal(delivered) {
		t.Fatalf("delivered_at/created_at 列未落到位: %v %v", row.DeliveredAt, row.CreatedAt)
	}
}

// delivered_at NULL 应回零值（未送达），config_id NULL 回 0。
func TestScanNotifyDeliveryRowNulls(t *testing.T) {
	row, err := scanNotifyDeliveryRow(func(dest ...any) error {
		*(dest[4].(*int64)) = 0
		*(dest[6].(*string)) = "skipped_dedup"
		*(dest[7].(*string)) = "重复命中被吸收"
		*(dest[8].(**time.Time)) = nil
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if row.ConfigID != 0 || !row.DeliveredAt.IsZero() || row.Status != "skipped_dedup" {
		t.Fatalf("空值回填错: %+v", row)
	}
}

// 投递状态白名单与 migration_notify_deliveries.sql 的 CHECK 同套。
func TestNotifyDeliveryStatusWhitelist(t *testing.T) {
	for _, s := range []string{"pending", "sent", "failed", "skipped_dedup", "skipped_quota", "skipped_off"} {
		if !notifyDeliveryStatuses[s] {
			t.Fatalf("白名单缺 %q", s)
		}
	}
	if notifyDeliveryStatuses["ok"] || notifyDeliveryStatuses[""] {
		t.Fatal("白名单不应放行未知状态")
	}
}

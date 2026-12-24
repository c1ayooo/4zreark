package test

// 模板仓 fingers/ 指纹入库（source='fingers-template'）的端到端验收：
// 用 app 同步产出的真实模板树走一遍「翻译 → 入库 → 幂等零写入」。
// 不造 fixture——ImportUpstream 是按 source 全量替换语义，往共享开发库里
// 导入小 fixture 会把 app 同步的真实规则清掉。转换正确性由
// internal/kernel/fingerimport_test.go 的单测覆盖。

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/internal/kernel"
	"github.com/c1ayooo/4zreark/internal/recon/fingerprint"
	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service"
)

func TestSyncTemplateFingers(t *testing.T) {
	r := openTestRepo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	tree := filepath.Join(kernel.DefaultTemplateRoot(), "tree")
	if _, err := os.Stat(filepath.Join(tree, "fingers")); err != nil {
		t.Skipf("跳过：模板树尚未同步（%s 不存在）——启动 app 完成首趟模板仓同步后再跑", tree)
	}
	svc := service.NewFingerprintSyncService()

	st, err := svc.SyncTemplateFingers(ctx, tree)
	if err != nil {
		t.Fatalf("模板指纹导入失败: %v", err)
	}
	if st.Rules == 0 {
		t.Fatalf("模板树应翻译出规则，实际 0（+%+v）", st)
	}

	fp := r.Fingerprints()
	rules, total, err := fp.ListRulesPage(ctx, repo.FpRuleFilter{
		Source: fingerprint.SourceTemplate, Page: 1, PageSize: 5,
	})
	if err != nil {
		t.Fatalf("分页查询失败: %v", err)
	}
	if total < 1 || len(rules) == 0 {
		t.Fatalf("模板指纹应可分页看到，total=%d", total)
	}
	for _, rule := range rules {
		if strings.TrimSpace(rule.Expression) == "" {
			t.Fatalf("模板指纹应带表达式: %+v", rule)
		}
	}

	// 同一棵树重复导入：哈希守卫应零写入（随 app 的 watcher 每拍触发，
	// 这条是「每次轮询都不产生写放大」的回归线）。
	st2, err := svc.SyncTemplateFingers(ctx, tree)
	if err != nil {
		t.Fatalf("重复导入失败: %v", err)
	}
	if st2.Imported != 0 {
		t.Fatalf("哈希未变应零写入，实际 Imported=%d", st2.Imported)
	}
	_, total2, err := fp.ListRulesPage(ctx, repo.FpRuleFilter{
		Source: fingerprint.SourceTemplate, Page: 1, PageSize: 5,
	})
	if err != nil || total2 != total {
		t.Fatalf("幂等后行数应不变: total=%d total2=%d err=%v", total, total2, err)
	}
}

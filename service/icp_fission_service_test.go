package service

import (
	"context"
	"testing"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/repo"
)

// TestNormalizeFissionICPs 备案号拆分/校验/去重：sites.icp 单元格逗号分隔多条，
// 复用 extractor 的正则口径（探活写入侧同源）；非备案号文本静默丢弃。
func TestNormalizeFissionICPs(t *testing.T) {
	got := normalizeFissionICPs([]string{
		"粤ICP备09111111号-1,京ICP证022187号",
		"沪ICP备14006631号", // 第二条单元格重复出现同一备案号应去重
		"备案号：粤ICP备09111111号-1",
		"not-an-icp-text",
		"",
	})
	want := []string{"粤ICP备09111111号-1", "京ICP证022187号", "沪ICP备14006631号"}
	if len(got) != len(want) {
		t.Fatalf("拆分去重结果不符：got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("第 %d 个备案号不符：got %q want %q", i, got[i], want[i])
		}
	}
	if normalizeFissionICPs(nil) != nil {
		t.Fatal("空输入应返回 nil")
	}
}

// TestFilterPendingICPs 水线过滤：已处理的备案号跳过，保持顺序。
func TestFilterPendingICPs(t *testing.T) {
	icps := []string{"粤ICP备09111111号", "京ICP证022187号", "沪ICP备14006631号"}
	done := map[string]int64{"京ICP证022187号": 1700000000}
	got := filterPendingICPs(icps, done)
	if len(got) != 2 || got[0] != "粤ICP备09111111号" || got[1] != "沪ICP备14006631号" {
		t.Fatalf("水线过滤结果不符：%v", got)
	}
	if all := filterPendingICPs(icps, nil); len(all) != 3 {
		t.Fatalf("空水线应全保留：%v", all)
	}
}

// TestFilterFissionDomains 候选过滤三关：全局禁扫黑名单、已知站点/种子/候选、
// 引擎结果内部去重。known 集合含 rejected 候选——用户拒绝过的域名不再反复进池。
func TestFilterFissionDomains(t *testing.T) {
	// filterFissionDomains 依赖禁扫黑名单（读全局配置），显式加载仓库默认
	// 配置（含 gov.cn 保护）。LoadConfig 幂等（sync.Once），不破坏其他用例。
	if config.Loaded() == nil {
		config.LoadConfig("../config/config.yaml")
	}

	known := map[string]bool{
		"known.example.cn":  true, // 已入库站点
		"seeded.example.cn": true, // 已有 domain 种子
		"rejected.cn":       true, // 已有候选（rejected）
	}
	domains := []string{
		"fresh-a.cn",        // 全新 → 保留
		"fresh-a.cn",        // 重复 → 去重
		"known.example.cn",  // 已知站点 → 丢
		"seeded.example.cn", // 已有种子 → 丢
		"rejected.cn",       // 已有候选 → 丢
		"www.gov.cn",        // 默认禁扫后缀 → 丢
		" sub.example.cn ",  // 空白规整后保留
	}
	got := filterFissionDomains(domains, known)
	if len(got) != 2 || got[0] != "fresh-a.cn" || got[1] != "sub.example.cn" {
		t.Fatalf("候选过滤结果不符：%v", got)
	}
}

// TestRunOnceWithoutRepoFails 无库环境 RunOnce 应报「数据层未初始化」，
// 而不是打真引擎或静默成功——worker 上误触发也停在第一道闸。
func TestRunOnceWithoutRepoFails(t *testing.T) {
	if repo.Default() != nil {
		t.Skip("跳过：测试进程已连接 PG")
	}
	svc := GetICPFissionService()
	if _, err := svc.RunOnce(context.Background(), 0); err == nil {
		t.Fatal("无数据层时 RunOnce 应返回错误")
	}
}

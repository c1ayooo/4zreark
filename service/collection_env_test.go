package service

import (
	"reflect"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/config"
)

// 阶段裁剪只认「外部二进制」的门：crawler→katana、dir_scan→spray。
// js_audit 走进程内 githubleak 检测器（js_secret_scan.go），vuln_scan 走
// 进程内 PoC 引擎（internal/pocengine）——历史上 js_audit 按 nuclei 二进制
// 判门，二进制移除后该阶段在任何机器上都会被恒定跳过。这组用例锁死：
// 即使机器上一个外部工具都没有，进程内模块也不得被裁。
func TestFilterStageByToolsTreatsInProcessModulesAsAlwaysAvailable(t *testing.T) {
	restore := stageToolAvailable
	stageToolAvailable = func(string) bool { return false }
	defer func() { stageToolAvailable = restore }()

	findStage := func(name string) collectionStageSpec {
		for _, spec := range collectionStageOrder {
			if spec.name == name {
				return spec
			}
		}
		t.Fatalf("阶段 %s 不在 collectionStageOrder 里", name)
		return collectionStageSpec{}
	}

	t.Run("enrich：js_audit 保留，dir_scan 裁掉", func(t *testing.T) {
		spec, reason := filterStageByTools(findStage(CollectionStageEnrich))
		has := func(st string) bool {
			for _, v := range spec.scanTypes {
				if v == st {
					return true
				}
			}
			return false
		}
		if !has("js_audit") {
			t.Errorf("js_audit 被裁掉（它是进程内模块，不应受工具可用性影响）：scanTypes=%v", spec.scanTypes)
		}
		if has("dir_scan") {
			t.Errorf("dir_scan 未被裁掉（spray 缺失时必须裁）：scanTypes=%v", spec.scanTypes)
		}
		if !strings.Contains(reason, "spray") {
			t.Errorf("跳过原因 %q 应提到 spray", reason)
		}
	})

	t.Run("crawl：katana 缺失时裁 crawler", func(t *testing.T) {
		spec, reason := filterStageByTools(findStage(CollectionStageCrawl))
		if len(spec.scanTypes) != 0 {
			t.Errorf("katana 缺失时 crawler 应被裁掉，scanTypes=%v", spec.scanTypes)
		}
		if !strings.Contains(reason, "katana") {
			t.Errorf("跳过原因 %q 应提到 katana", reason)
		}
	})
}

// Tools 快照只列外部二进制（gogo/katana/spray/httpx），进程内能力
// （PoC 引擎、JS 审计）不进清单——防止未来再有人把进程内模块按
// 「工具缺失」降级到 staged。
func TestEvaluateCollectionEnvToolsOnlyListsExternalBinaries(t *testing.T) {
	config.LoadConfig("../config/config.yaml")

	env := EvaluateCollectionEnv(0, "full")
	want := []string{"gogo", "httpx", "katana", "spray"}
	if got := keys(env.Tools); !reflect.DeepEqual(got, want) {
		t.Errorf("Tools 键集合 = %v，want %v（nuclei 已随二进制移除，不得回列表）", got, want)
	}
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

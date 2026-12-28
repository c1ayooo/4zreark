package service

import (
	"context"
	"reflect"
	"testing"

	"github.com/c1ayooo/4zreark/repo"
)

// 探测侧的 expression 通道：库内规则绝大多数只有 expression（fingers 快照 / 种子 / 模板仓 /
// learned），此前 Match 只评估条件树，规则加载器又只取条件树规则——探活复核（AutoVerify →
// ApplyToSite）确实在跑，却永远 0 命中、一行 fingerprint_hits 都不写。这里锁住：
//  1. expression 规则按表达式对快照求值，命中按 rule_id 回报、按规则名进技术栈；
//  2. 本轮参与判定的规则全集（universe，PruneHits 的清理边界）包含全部编译成功的 expression 规则；
//  3. 表达式编译失败的规则被跳过：不命中、也不进 universe；
//  4. 探测快照里没有的观测（证书、路径）不参与，只有依赖它们的规则不命中；
//  5. 规则集没变时二次 Match 不重新加载（进程级缓存，TTL 内复用）。
func TestMatchEvaluatesExpressionRules(t *testing.T) {
	ctx := context.Background()
	nginxOnly := func() *fpRuleSet {
		return buildRuleSet(nil, []*repo.FpRule{
			{ID: "r000000000000000000nginx", Name: "nginx", Enabled: true, Expression: `header ~= "nginx"`},
		})
	}
	svc := &FingerprintService{ruleLoader: func(context.Context) (*fpRuleSet, error) { return nginxOnly(), nil }}

	t.Run("Server:nginx 命中 nginx", func(t *testing.T) {
		ids, tech, universe, err := svc.Match(ctx, ResponseSnapshot{
			StatusCode: 200, Server: "nginx/1.24.0", Headers: map[string]string{"server": "nginx/1.24.0"},
		})
		if err != nil {
			t.Fatalf("Match 失败: %v", err)
		}
		if want := []string{"r000000000000000000nginx"}; !reflect.DeepEqual(ids, want) {
			t.Fatalf("ids = %v, want %v", ids, want)
		}
		if want := []string{"nginx"}; !reflect.DeepEqual(tech, want) {
			t.Fatalf("tech = %v, want %v", tech, want)
		}
		if want := []string{"r000000000000000000nginx"}; !reflect.DeepEqual(universe, want) {
			t.Fatalf("universe = %v, want %v", universe, want)
		}
	})

	t.Run("nginx 规则不匹配 Server:openresty", func(t *testing.T) {
		// 固化现状：header~="nginx" 与 openresty 无关；openresty 由种子规则 openresty 负责。
		ids, tech, universe, err := svc.Match(ctx, ResponseSnapshot{
			StatusCode: 200, Server: "openresty", Headers: map[string]string{"server": "openresty"},
		})
		if err != nil {
			t.Fatalf("Match 失败: %v", err)
		}
		if len(ids) != 0 || len(tech) != 0 {
			t.Fatalf("不应命中，实际 ids=%v tech=%v", ids, tech)
		}
		// 没命中也算参与判定：universe 要带上，PruneHits 才能清掉这条规则的旧命中。
		if len(universe) != 1 {
			t.Fatalf("universe 应含参与判定的 nginx 规则，实际 %v", universe)
		}
	})

	t.Run("多条规则与编译失败", func(t *testing.T) {
		rs := buildRuleSet(nil, []*repo.FpRule{
			{ID: "r0000000000000000000001", Name: "nginx", Enabled: true, Expression: `header ~= "nginx"`},
			{ID: "r0000000000000000000002", Name: "openresty", Enabled: true, Expression: `header = "openresty"`},
			// 编译失败：不得拖垮整批，也不得进 universe
			{ID: "r0000000000000000000003", Name: "broken", Enabled: true, Expression: `header ~= "unclosed`},
			// 依赖探测快照里没有的观测（cert）：不命中
			{ID: "r0000000000000000000004", Name: "cert-only", Enabled: true, Expression: `cert = "Example Corp"`},
			// body 规则：命中
			{ID: "r0000000000000000000005", Name: "body-app", Enabled: true, Expression: `body = "wp-content"`},
			// 同名重复：引擎按 name 存，ID 映射只跟第一条
			{ID: "r0000000000000000000006", Name: "nginx", Enabled: true, Expression: `header = "nginx"`},
		})
		svc := &FingerprintService{ruleLoader: func(context.Context) (*fpRuleSet, error) { return rs, nil }}
		ids, tech, universe, err := svc.Match(ctx, ResponseSnapshot{
			StatusCode: 200, Server: "openresty/1.21.4",
			Headers: map[string]string{"server": "openresty/1.21.4"},
			Body:    `<html><body><a href="/wp-content/logo.png">x</a></body></html>`,
		})
		if err != nil {
			t.Fatalf("Match 失败: %v", err)
		}
		sortStrings(ids)
		if want := []string{"r0000000000000000000002", "r0000000000000000000005"}; !reflect.DeepEqual(ids, want) {
			t.Fatalf("ids = %v, want %v", ids, want)
		}
		sortStrings(tech)
		if want := []string{"body-app", "openresty"}; !reflect.DeepEqual(tech, want) {
			t.Fatalf("tech = %v, want %v", tech, want)
		}
		sortStrings(universe)
		if want := []string{"r0000000000000000000001", "r0000000000000000000002", "r0000000000000000000004", "r0000000000000000000005"}; !reflect.DeepEqual(universe, want) {
			t.Fatalf("universe = %v, want %v（编译成功的全部规则，含未命中的；不含编译失败与同名重复）", universe, want)
		}
		// 同名重复的 nginx：ID 映射跟第一条
		if got := rs.exprIDs["nginx"]; got != "r0000000000000000000001" {
			t.Fatalf("exprIDs[nginx] = %q, want r0000000000000000000001", got)
		}
	})

	t.Run("规则集未变时不重新加载", func(t *testing.T) {
		loads := 0
		cached := &FingerprintService{ruleLoader: func(ctx context.Context) (*fpRuleSet, error) {
			return cachedRuleSet(ctx, func(context.Context) (*fpRuleSet, error) {
				loads++
				return nginxOnly(), nil
			})
		}}
		NewFingerprintService().Invalidate()
		for i := 0; i < 3; i++ {
			if _, _, _, err := cached.Match(ctx, ResponseSnapshot{StatusCode: 200, Server: "nginx"}); err != nil {
				t.Fatalf("第 %d 次 Match 失败: %v", i+1, err)
			}
		}
		if loads != 1 {
			t.Fatalf("TTL 内三次 Match 应只加载一次规则，实际 %d 次", loads)
		}
		NewFingerprintService().Invalidate()
		if _, _, _, err := cached.Match(ctx, ResponseSnapshot{StatusCode: 200, Server: "nginx"}); err != nil {
			t.Fatalf("失效后 Match 失败: %v", err)
		}
		if loads != 2 {
			t.Fatalf("Invalidate 后应重新加载，实际共 %d 次", loads)
		}
	})
}

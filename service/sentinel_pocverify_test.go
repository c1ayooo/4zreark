package service

// classifyNeutronVerdict 表测：覆盖 neutron-runner 输出协议的全部判定分支
// （命中 / 零命中完成 / 沙箱墙钟超时 / 异常退出），不需要 docker 与数据库。

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/sentinelsandbox"
)

func TestClassifyNeutronVerdict(t *testing.T) {
	cases := []struct {
		name       string
		res        sentinelsandbox.ExecResult
		wantV      string
		wantPassed bool
	}{
		{
			name:       "命中一行",
			res:        sentinelsandbox.ExecResult{ExitCode: 0, Log: "{\"template_id\":\"poc-x\",\"url\":\"http://pocverify-target:80\"}\n{\"summary\":true,\"total\":1}\n"},
			wantV:      "vulnerable",
			wantPassed: true,
		},
		{
			name:       "命中多行按次数计",
			res:        sentinelsandbox.ExecResult{ExitCode: 0, Log: fmt.Sprintf("%s%s", "{\"template_id\":\"poc-x\"}\n{\"template_id\":\"poc-x\"}\n", "{\"summary\":true,\"total\":2}\n")},
			wantV:      "vulnerable",
			wantPassed: true,
		},
		{
			name:       "零命中完成",
			res:        sentinelsandbox.ExecResult{ExitCode: 0, Log: "{\"summary\":true,\"total\":0}\n"},
			wantV:      "not_vulnerable",
			wantPassed: false,
		},
		{
			name:       "沙箱墙钟超时",
			res:        sentinelsandbox.ExecResult{TimedOut: true, Log: "{\"template_id\":\"poc-x\"}\n"},
			wantV:      "error",
			wantPassed: false,
		},
		{
			name:       "异常退出无有效输出",
			res:        sentinelsandbox.ExecResult{ExitCode: 137},
			wantV:      "error",
			wantPassed: false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := classifyNeutronVerdict(&c.res)
			if got.Verdict != c.wantV || got.Passed != c.wantPassed {
				t.Fatalf("verdict=%s passed=%v，期望 %s/%v（reason=%s）", got.Verdict, got.Passed, c.wantV, c.wantPassed, got.Reason)
			}
		})
	}
}

// 靶场验证的前置条件不满足（未开启 / 哨兵未启用）要返回 *PocVerifyUnavailableError：
// 接口层据此回 400。靶场验证按硬规则 4 默认关闭，「没开」是常态，此前被当成 500。
func TestTriggerPocVerifyDisabledIsUnavailableError(t *testing.T) {
	// 按发行模板配置走：poc_verify.enabled=false（硬规则 4）。未加载配置时代码默认值是开启。
	config.LoadConfig("../config/config.yaml")
	if pocVerifyEnabled() {
		t.Skip("跳过：当前配置开启了靶场验证")
	}
	err := TriggerPocVerify(context.Background(), 1, false)
	if err == nil {
		t.Fatal("未开启时应报错")
	}
	var unavailable *PocVerifyUnavailableError
	if !errors.As(err, &unavailable) {
		t.Errorf("应返回 *PocVerifyUnavailableError，得到 %T: %v", err, err)
	}
	if !strings.Contains(err.Error(), "未开启") {
		t.Errorf("错误信息应说明未开启: %v", err)
	}
}

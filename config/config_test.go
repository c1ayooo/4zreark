package config

import "testing"

// TestJWTSecretIsDefault 锁定 main.go 启动守卫依赖的判定函数：
// 仓库默认值与空串必须都判为「默认」，否则拒绝启动的守卫形同虚设。
func TestJWTSecretIsDefault(t *testing.T) {
	// 仓库默认值：守卫必须拦截。
	if !(&JWTConfig{Secret: DefaultJWTSecret}).JWTSecretIsDefault() {
		t.Errorf("默认密钥应判为默认值，却返回 false: %q", DefaultJWTSecret)
	}

	// 自定义随机串：守卫必须放行，正常部署走这条路。
	custom := "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	if (&JWTConfig{Secret: custom}).JWTSecretIsDefault() {
		t.Errorf("自定义随机密钥不应判为默认值: %q", custom)
	}

	// 空串：实现把它与默认值同等拦截（config.yaml 模板留空即由守卫拦下）。
	if !(&JWTConfig{Secret: ""}).JWTSecretIsDefault() {
		t.Error("空串密钥应判为默认值（与默认串同等拦截）")
	}
}

// TestICPFissionDefaults 锁定裂变反查的默认值口径：
// 开关未配置（nil）默认开启（yaml 模板可不写这段），间隔与单轮限额有兜底。
func TestICPFissionDefaults(t *testing.T) {
	old := cfg
	t.Cleanup(func() { cfg = old })

	cfg = &Config{}
	if !ICPFissionEnabled() {
		t.Error("未配置 enabled 应默认开启")
	}
	off := false
	cfg.ICPFission.Enabled = &off
	if ICPFissionEnabled() {
		t.Error("显式 false 应关闭")
	}

	cfg = &Config{}
	cfg.ICPFission.Normalize()
	if cfg.ICPFission.IntervalHours != 6 || cfg.ICPFission.PerRunLimit != 10 {
		t.Errorf("默认值应为 interval=6h per_run=10，实际 %d/%d",
			cfg.ICPFission.IntervalHours, cfg.ICPFission.PerRunLimit)
	}
}

// TestNodeRoleAndLocalScanSemantics 表驱动锁定节点角色与本机扫描开关的组合口径：
// master 与 all 同为控制面（行为等价），本机扫描未配置默认开启、显式 false 才关闭；
// worker 永远不做本机扫描。这是 main.go 装配分支（SetLocalFallback / NodeRuntime 注册）
// 与「暂无可用扫描节点」提示条件共同依赖的判定。
func TestNodeRoleAndLocalScanSemantics(t *testing.T) {
	on, off := true, false

	type want struct {
		controlPlane bool
		scanner      bool
		localScan    bool
		roleAfter    string // Normalize 之后的 role；空串表示不断言
	}

	cases := []struct {
		name      string
		role      string
		localScan *bool
		normalize bool
		want      want
	}{
		// RunsScanner 语义是「以扫描 worker 身份运行」：all 是控制面＋扫描，worker 是纯扫描。
		{"all 未配置 local_scan 默认开", NodeRoleAll, nil, false,
			want{true, true, true, ""}},
		{"master 未配置 local_scan 默认开（与 all 等价）", NodeRoleMaster, nil, false,
			want{true, false, true, ""}},
		{"worker 即使配置 true 也不做本机扫描", NodeRoleWorker, &on, false,
			want{false, true, false, ""}},
		{"all 显式关闭", NodeRoleAll, &off, false,
			want{true, true, false, ""}},
		{"master 显式关闭", NodeRoleMaster, &off, false,
			want{true, false, false, ""}},
		{"空 role 归一为 all", "", nil, true,
			want{true, true, true, NodeRoleAll}},
		{"非法 role 归一为 all", "solo", nil, true,
			want{true, true, true, NodeRoleAll}},
		{"worker 归一不变", NodeRoleWorker, nil, true,
			want{false, true, false, NodeRoleWorker}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := &NodeConfig{Role: tc.role, LocalScan: tc.localScan}
			if tc.normalize {
				n.Normalize()
			}
			if got := n.RunsControlPlane(); got != tc.want.controlPlane {
				t.Errorf("RunsControlPlane() = %v, want %v", got, tc.want.controlPlane)
			}
			if got := n.RunsScanner(); got != tc.want.scanner {
				t.Errorf("RunsScanner() = %v, want %v", got, tc.want.scanner)
			}
			if got := n.LocalScanEnabled(); got != tc.want.localScan {
				t.Errorf("LocalScanEnabled() = %v, want %v", got, tc.want.localScan)
			}
			if tc.want.roleAfter != "" && n.Role != tc.want.roleAfter {
				t.Errorf("Normalize 后 role = %q, want %q", n.Role, tc.want.roleAfter)
			}
		})
	}
}

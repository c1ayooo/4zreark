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

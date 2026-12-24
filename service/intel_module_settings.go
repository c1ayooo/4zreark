package service

// 情报模块开关的管理面（契约 §C.12）：这组设置键原先只能靠 SQL 改——设置接口是
// 白名单，只放行基座的 5 个 vulnintel.* 键，「危险能力默认关、管理员显式开启」
// 里的「管理员开启」在产品里没有入口。这里给全部键一张表：读的时候缺键补默认值，
// 写的时候按表校验，有变化的逐条写操作日志（硬规则 4：留审计）。

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/c1ayooo/4zreark/repo"
)

// intelSwitchDef 是一个可管理的设置键。
type intelSwitchDef struct {
	Key     string   // vuln_intel_settings 的键
	Name    string   // 接口里的短名（GET / PUT /api/vuln-intel/settings 的 module 对象）
	Default string   // 缺键时的取值；布尔键只有 "true" / "false"
	Choices []string // 非空 = 枚举键，取值必须在其中
	Label   string   // 中文名，操作日志与界面文案同源
	// Audit 标记硬规则 4 点名的危险能力（AI 用量 / 出网抓取 / 对外推送）：
	// 变更必须逐条写操作日志。其余键也记，只是语义上不属于「危险能力」。
	Audit bool
}

// intelSwitchDefs 是全部可管理键。顺序即界面顺序：采集 → 富化 → 分析 → 出网 → 对外。
var intelSwitchDefs = []intelSwitchDef{
	{Key: "intel.kernel.sync_enabled", Name: "kernel_sync", Default: "true", Label: "内核情报同步（KEV / NVD / GHSA）"},
	{Key: "intel.kernel.fastlane_enabled", Name: "kernel_fastlane", Default: "false", Label: "近期高危快通道"},
	{Key: "intel.kernel.poc_enabled", Name: "kernel_poc", Default: "false", Label: "GitHub PoC 仓库检索（高危待捕）", Audit: true},
	{Key: "intel.kernel.epss_enabled", Name: "kernel_epss", Default: "false", Label: "FIRST EPSS 评分同步", Audit: true},
	{Key: "intel.merge.enabled", Name: "merge", Default: "true", Label: "统一实体归并"},
	{Key: "intel.analysis.enabled", Name: "analysis", Default: "false", Label: "AI 研判", Audit: true},
	{Key: "intel.analysis.scope", Name: "analysis_scope", Default: "manual", Choices: []string{"manual", "new_high", "critical_only"}, Label: "AI 研判触发范围"},
	{Key: "intel.audit.l2_enabled", Name: "audit_l2", Default: "false", Label: "L2 AI 代码审计", Audit: true},
	{Key: "intel.archive.auto", Name: "archive_auto", Default: "false", Label: "新载体自动归档（出网抓取）", Audit: true},
	{Key: "intel.exposure.enabled", Name: "exposure", Default: "false", Label: "排查语句定时生成"},
	{Key: "poc_publish.enabled", Name: "publish", Default: "false", Label: "载体发布到模板仓（对外推送）", Audit: true},
}

// 按短名与键各建一张索引，查表不每次线性扫。
var (
	intelSwitchByName = func() map[string]int {
		m := make(map[string]int, len(intelSwitchDefs))
		for i, d := range intelSwitchDefs {
			m[d.Name] = i
		}
		return m
	}()
	intelSwitchByKey = func() map[string]int {
		m := make(map[string]int, len(intelSwitchDefs))
		for i, d := range intelSwitchDefs {
			m[d.Key] = i
		}
		return m
	}()
)

// IntelModuleSettings 把库里的键值投影成接口形态：短名 → 取值，缺键补默认值。
// 调用方拿到的是一份稳定的全量表，界面不必关心某个键「还没落库」。
func IntelModuleSettings(kv map[string]string) map[string]string {
	out := make(map[string]string, len(intelSwitchDefs))
	for _, d := range intelSwitchDefs {
		v := strings.TrimSpace(kv[d.Key])
		if v == "" {
			v = d.Default
		}
		out[d.Name] = v
	}
	return out
}

// IntelModuleSwitches 返回开关定义（界面按它渲染标签与顺序，不另抄一份文案）。
type IntelModuleSwitch struct {
	Name    string   `json:"name"`
	Key     string   `json:"key"`
	Value   string   `json:"value"`
	Default string   `json:"default"`
	Choices []string `json:"choices,omitempty"`
	Label   string   `json:"label"`
	Audit   bool     `json:"audit"`
}

// IntelModuleSwitchList 是带元数据的开关清单。
func IntelModuleSwitchList(values map[string]string) []IntelModuleSwitch {
	out := make([]IntelModuleSwitch, 0, len(intelSwitchDefs))
	for _, d := range intelSwitchDefs {
		out = append(out, IntelModuleSwitch{
			Name: d.Name, Key: d.Key, Value: values[d.Name], Default: d.Default,
			Choices: d.Choices, Label: d.Label, Audit: d.Audit,
		})
	}
	return out
}

// intelSettingChange 是一条「某键从 A 改到 B」的记录。
type intelSettingChange struct {
	def    intelSwitchDef
	Before string
	After  string
}

// normalizeModuleSettings 校验接口传入的开关补丁（短名 → 新值），返回
// 「设置键 → 取值」。未知短名报错而不是静默忽略：调用方以为改成功了更糟。
func normalizeModuleSettings(in map[string]any) (map[string]string, error) {
	out := make(map[string]string, len(in))
	for name, raw := range in {
		i, ok := intelSwitchByName[name]
		if !ok {
			return nil, fmt.Errorf("未知的开关项 %s", name)
		}
		d := intelSwitchDefs[i]
		if len(d.Choices) > 0 {
			v, ok := raw.(string)
			if !ok || !slices.Contains(d.Choices, v) {
				return nil, fmt.Errorf("设置项 %s 取值非法（可选：%s）", d.Label, strings.Join(d.Choices, " / "))
			}
			out[d.Key] = v
			continue
		}
		b, ok := raw.(bool)
		if !ok {
			return nil, fmt.Errorf("设置项 %s 取值非法（应为布尔值）", d.Label)
		}
		out[d.Key] = strconv.FormatBool(b)
	}
	return out, nil
}

// applyModuleSettings 写入开关补丁，返回实际发生变化的条目（值没变的不算）。
func applyModuleSettings(ctx context.Context, st repo.IntelRepo, patch map[string]string) ([]intelSettingChange, error) {
	before, err := st.GetSettings(ctx)
	if err != nil {
		return nil, err
	}
	var changes []intelSettingChange
	// 按定义顺序写，日志顺序稳定。
	for _, key := range slices.Sorted(maps.Keys(patch)) {
		val := patch[key]
		if before[key] == val {
			continue
		}
		if err := st.SetSetting(ctx, key, val); err != nil {
			return changes, err
		}
		changes = append(changes, intelSettingChange{
			def:    intelSwitchDefs[intelSwitchByKey[key]],
			Before: strings.TrimSpace(before[key]),
			After:  val,
		})
	}
	return changes, nil
}

// auditModuleSettings 把开关变更逐条写进操作日志。
func auditModuleSettings(ctx context.Context, actor IntelSettingsActor, changes []intelSettingChange) {
	if len(changes) == 0 || repo.Default() == nil {
		return
	}
	if actor.Username == "" {
		actor.Username = "system"
	}
	for _, c := range changes {
		action := "intel.setting"
		if c.Audit() {
			action = "intel.setting.dangerous"
		}
		if err := repo.Default().LogOperation(ctx, repo.OperationLogInput{
			UserID: actor.UserID, Username: actor.Username, Action: action,
			Module: "vuln-intel", Target: c.def.Key,
			Detail: fmt.Sprintf("%s：%s → %s", c.def.Label, settingChangeLabel(c.Before), settingChangeLabel(c.After)),
			IP:     actor.IP,
		}); err != nil {
			log.Printf("[intel] 开关变更审计写入失败（%s）: %v", c.def.Key, err)
		}
	}
}

// settingChangeLabel 把取值翻成中文；没落过库的键按「默认」显示。
func settingChangeLabel(v string) string {
	switch strings.TrimSpace(v) {
	case "":
		return "默认"
	case "true":
		return "开"
	case "false":
		return "关"
	case "manual":
		return "仅手动"
	case "new_high":
		return "新增高危"
	case "critical_only":
		return "仅严重"
	default:
		return v
	}
}

// Audit 报告这条变更是否属于硬规则 4 点名的危险能力。
func (c intelSettingChange) Audit() bool { return c.def.Audit }

// IntelSettingsActor 是改设置的人（操作日志用）。
type IntelSettingsActor struct {
	UserID   string
	Username string
	IP       string
}

// errNoModuleSetting 是补丁里一个有效键都没有时的错误。
var errNoModuleSetting = errors.New("module 里没有可用的设置项")

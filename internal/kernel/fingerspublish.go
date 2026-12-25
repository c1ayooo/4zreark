package kernel

// fingers/http 规则文件的编辑视图与整树校验（指纹反哺发布用，2026-12-25）。
//
// 模板仓 fingers/<协议>/<分类>.yaml 是「规则列表」：每条 name/level/rule[]/
// send_data/info，rule 内 regexps 字段间 AND、clause 间 OR（4zrecon finger
// 包 match.go 的既定语义）。本文件提供：
//   - 与该格式对应的编辑视图结构（yaml.v3 直读直写，未知字段靠 yaml.Node
//     在调用方保序保留，结构体只覆盖已知键）；
//   - ValidateFingersRepo：发布推送前的整树硬校验（finger.LoadDir 解析，
//     error 阻断——硬规则 9 同口径；返回解析出的规则数供日志）。
//
// 为什么放 kernel：finger.LoadDir 是 4zrecon 的包，kernel 是唯一允许
// import 4zrecon 的层（AGENTS §4.3/§5）。

import (
	"fmt"

	"github.com/c1ayooo/4zrecon/finger"
)

// FingersFaviconYAML regexps.favicon 的值（对象：md5 / mmh3 值列表）。
type FingersFaviconYAML struct {
	MD5  []string `yaml:"md5,omitempty"`
	MMH3 []string `yaml:"mmh3,omitempty"`
}

// FingersRegexpsYAML regexps 的已知字段。值列表内 OR、字段间 AND。
// favicon 是对象键（与 body 等字符串列表键不同形），与 4zrecon fingers
// 上游数据的两种形态兼容（见 internal/recon/fingerprint/fingers_sources.go）。
type FingersRegexpsYAML struct {
	Body    []string            `yaml:"body,omitempty"`
	Title   []string            `yaml:"title,omitempty"`
	Server  []string            `yaml:"server,omitempty"`
	Header  []string            `yaml:"header,omitempty"`
	Favicon *FingersFaviconYAML `yaml:"favicon,omitempty"`
}

// FingersClauseYAML rule 列表的一个 clause。
type FingersClauseYAML struct {
	Regexps FingersRegexpsYAML `yaml:"regexps"`
}

// FingersRuleYAML 一条规则（fingers/http/*.yaml 列表的一项）。
type FingersRuleYAML struct {
	Name     string              `yaml:"name"`
	Level    int                 `yaml:"level,omitempty"`
	Rule     []FingersClauseYAML `yaml:"rule"`
	SendData string              `yaml:"send_data,omitempty"`
	Info     string              `yaml:"info,omitempty"`
}

// ValidateFingersRepo 发布推送前的整树硬校验：fingers/ 必须能被 4zrecon
// finger.LoadDir 完整解析且至少有一条规则。error 一律阻断发布（坏规则
// 进不了共享仓，与 template.Validate 同口径）。
func ValidateFingersRepo(dir string) (int, error) {
	set, err := finger.LoadDir(dir)
	if err != nil {
		return 0, fmt.Errorf("fingers 树解析失败: %w", err)
	}
	if len(set.Rules) == 0 {
		return 0, fmt.Errorf("fingers 树解析结果为空")
	}
	return len(set.Rules), nil
}

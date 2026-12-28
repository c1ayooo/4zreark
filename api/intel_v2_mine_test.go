package api

import "testing"

// 「命中我方」开关认 mine=true 与 mine=1 两种写法：页面深链与 AGENTS.md 写的是 ?mine=1，
// 接口此前只认 true，Agent 照文档直连拿不到过滤结果。其余值一律按未开启处理。
func TestWantsMine(t *testing.T) {
	for _, raw := range []string{"true", "1", "TRUE", " true ", "1 "} {
		if !wantsMine(raw) {
			t.Errorf("wantsMine(%q) 应为 true", raw)
		}
	}
	for _, raw := range []string{"", "0", "false", "yes", "no", "2"} {
		if wantsMine(raw) {
			t.Errorf("wantsMine(%q) 应为 false", raw)
		}
	}
}

package service

import (
	"reflect"
	"testing"
)

// 下一阶段的输入＝阶段窗口内新落库的资产 ＋ 用户种子目标（collection_plan_service.go
// 的 mergeStageTargets）。压三种情形：
//   - S1 对 IP / 无子域的主域没有新产出时，种子要顶上，后续阶段不能因为「没有输入」被跳过；
//   - 窗口产出里已经有某个种子（比如主域被探活后落库）时不重复；
//   - 去空白、不区分大小写；两边的空串都丢掉；窗口产出排在种子前面。
func TestMergeStageTargetsKeepsSeeds(t *testing.T) {
	cases := []struct {
		name     string
		observed []string
		seeds    []string
		want     []string
	}{
		{"S1 无产出，种子顶上", nil, []string{"172.30.254.2", "10.0.0.0/24"}, []string{"172.30.254.2", "10.0.0.0/24"}},
		{"产出与种子重叠时去重", []string{"a.example.test", "example.test"}, []string{"example.test", "172.30.254.2"},
			[]string{"a.example.test", "example.test", "172.30.254.2"}},
		{"大小写与空白", []string{" A.example.test ", ""}, []string{"a.example.test", " ", "b.example.test"},
			[]string{"A.example.test", "b.example.test"}},
		{"两边都空", []string{""}, []string{"  "}, []string{}},
	}
	for _, tc := range cases {
		if got := mergeStageTargets(tc.observed, tc.seeds); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: mergeStageTargets = %q, want %q", tc.name, got, tc.want)
		}
	}
}

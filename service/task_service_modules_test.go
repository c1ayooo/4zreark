package service

import (
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/models"
)

// 创建任务时的模块校验（validateTaskModules）：自定义组合一个流水线模块都没选，此前要等
// 任务启动后才以「no entry module available」失败。非 custom 类型与阶段子任务不检查。
func TestValidateTaskModules(t *testing.T) {
	cases := []struct {
		name    string
		task    *models.Task
		wantErr string // 空＝应通过；否则错误信息应包含的片段
	}{
		{"空模块的自定义组合", &models.Task{Type: models.TaskTypeCustom}, "至少要选择一个模块"},
		{"只勾了独立执行器的自定义组合", &models.Task{Type: models.TaskTypeCustom,
			Config: models.TaskConfig{ScanTypes: []string{"service_detect"}}}, "独立执行器"},
		{"未知模块名", &models.Task{Type: models.TaskTypeCustom,
			Config: models.TaskConfig{ScanTypes: []string{"no-such"}}}, "不进入流水线"},
		{"有流水线模块", &models.Task{Type: models.TaskTypeCustom,
			Config: models.TaskConfig{ScanTypes: []string{"port_scan", "service_detect"}}}, ""},
		{"固定类型不检查", &models.Task{Type: models.TaskTypePortScan}, ""},
		{"信息收集不检查（走默认模块集）", &models.Task{Type: models.TaskTypeCollection}, ""},
		{"阶段子任务不检查", &models.Task{Type: models.TaskTypeCustom, Stage: CollectionStageProbe}, ""},
	}
	for _, tc := range cases {
		err := validateTaskModules(tc.task)
		switch {
		case tc.wantErr == "" && err != nil:
			t.Errorf("%s: 不应报错，得到 %v", tc.name, err)
		case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
			t.Errorf("%s: 应报含 %q 的错误，得到 %v", tc.name, tc.wantErr, err)
		}
	}
}

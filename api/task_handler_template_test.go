package api

import (
	"reflect"
	"strings"
	"testing"

	"github.com/c1ayooo/4zreark/models"
)

// from-template 的模块收窄（restrictTemplateScanTypes）：策略同时勾了流水线模块与
// 独立执行器类型时，前端拆单下发，流水线任务只带流水线模块——与任务创建表单同一条规则。
// 收窄只能取模板原模块集的子集；空集会收窄出一个没有入口模块的任务，越界则是改写而非
// 收窄，两者都按中文参数错误拒绝。
func TestRestrictTemplateScanTypes(t *testing.T) {
	base := models.TaskConfig{
		ScanTypes:    []string{"subdomain", "port_scan", "crawler", "service_detect"},
		PortScanMode: "top1000",
	}
	types := func(c models.TaskConfig) string { return strings.Join(c.ScanTypes, ",") }

	t.Run("不传则原样返回", func(t *testing.T) {
		got, err := restrictTemplateScanTypes(base, nil)
		if err != nil {
			t.Fatalf("不应报错: %v", err)
		}
		if !reflect.DeepEqual(got, base) {
			t.Errorf("配置应原样返回: %+v", got)
		}
	})

	t.Run("收窄到流水线模块，其余配置保留，模板不被改写", func(t *testing.T) {
		got, err := restrictTemplateScanTypes(base, []string{"subdomain", "crawler", "port_scan"})
		if err != nil {
			t.Fatalf("不应报错: %v", err)
		}
		if types(got) != "subdomain,crawler,port_scan" {
			t.Errorf("ScanTypes = %s, want subdomain,crawler,port_scan", types(got))
		}
		if got.PortScanMode != "top1000" {
			t.Errorf("PortScanMode = %s, want top1000", got.PortScanMode)
		}
		if types(base) != "subdomain,port_scan,crawler,service_detect" {
			t.Errorf("模板配置被改写: %s", types(base))
		}
	})

	t.Run("重复类型去重", func(t *testing.T) {
		got, err := restrictTemplateScanTypes(base, []string{"port_scan", "port_scan"})
		if err != nil || types(got) != "port_scan" {
			t.Errorf("got %q, err=%v, want port_scan", types(got), err)
		}
	})

	t.Run("空集与越界报参数错误", func(t *testing.T) {
		if _, err := restrictTemplateScanTypes(base, []string{}); err == nil || !strings.Contains(err.Error(), "不能为空") {
			t.Errorf("空集应报「不能为空」，得到 %v", err)
		}
		_, err := restrictTemplateScanTypes(base, []string{"subdomain", "exposure_scan"})
		if err == nil || !strings.Contains(err.Error(), "exposure_scan 不在策略的模块集内") {
			t.Errorf("越界应报「不在策略的模块集内」，得到 %v", err)
		}
	})
}

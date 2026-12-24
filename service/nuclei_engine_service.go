package service

// nuclei_engine_service.go：进程内 PoC 引擎（neutron，经 internal/pocengine 适配）
// 的全局单例。nuclei 二进制已被引擎取代，这里不再有下载/更新/二进制管理——
// 模板的事实源是 PG pocs 表，物化目录由各执行链路自带（手动扫描用临时目录、
// 自动验证用 poc-cache）。
//
// 单例只做两件事：给需要「全局引擎」语义的地方（/api/nuclei/runtime/status 兼容桩、
// 工具面板模板计数）提供模板计数与状态；以及启动时若 data/pocs-engine 已有物化
// 模板则预加载，省掉首个扫描前的加载成本。目录没人写入时保持空引擎，扫描链路
// 在扫描前各自加载（手动扫描与自动验证模板目录不同，按约定各自新建独立实例，
// 避免 LoadTemplateDir 整体替换互相冲模板）。

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"sync"

	"github.com/c1ayooo/4zreark/internal/pocengine"
	"github.com/c1ayooo/4zreark/repo"
)

var (
	pocEngineOnce sync.Once
	pocEngine     *pocengine.Engine
)

// POCEngineTemplatesDir 全局引擎的预加载模板目录（ZRE_POCS_ENGINE_DIR 可覆盖）。
// 目录不存在或为空时返回空串——单例保持空引擎，由扫描链路自行加载。
func POCEngineTemplatesDir() string {
	dir := os.Getenv("ZRE_POCS_ENGINE_DIR")
	if dir == "" {
		dir = filepath.Join("data", "pocs-engine")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) == 0 {
		return ""
	}
	return dir
}

// GetPOCEngine 返回全局 PoC 引擎单例（sync.Once）。启动时若
// data/pocs-engine（或 ZRE_POCS_ENGINE_DIR）已有物化模板则预加载；
// 预加载失败不致命——引擎保持空集，扫描前各链路会再加载自己的目录。
func GetPOCEngine() *pocengine.Engine {
	pocEngineOnce.Do(func() {
		e := &pocengine.Engine{}
		if dir := POCEngineTemplatesDir(); dir != "" {
			if err := e.LoadTemplateDir(dir, pocengine.FilterOptions{TimeoutSeconds: 10}); err != nil {
				log.Printf("[pocengine] 预加载 %s 失败（扫描前各链路会重新加载）: %v", dir, err)
			} else if n := e.Count(); n > 0 {
				log.Printf("[pocengine] 预加载 %s：%d 个模板", dir, n)
			}
		}
		pocEngine = e
	})
	return pocEngine
}

// PoCEngineStatus 是 PoC 引擎对外的状态摘要（设置页 / 工具面板 / 兼容接口共用）。
// 模板数取 PoC 库里启用的 nuclei 模板数——那才是扫描时真正物化执行的集合；
// 全局单例只是预加载缓存，没人往 data/pocs-engine 写，不能拿它的计数充数。
// 数据库不可用时 template_count 返回 -1（「未知」），由调用方决定怎么展示。
func PoCEngineStatus(ctx context.Context) map[string]any {
	count := int64(-1)
	if r := repo.Default(); r != nil {
		if st, err := r.Pocs().Stats(ctx); err == nil && st != nil {
			count = st.Enabled
		}
	}
	return map[string]any{
		"engine":                  "neutron-inprocess",
		"root":                    "(进程内引擎)",
		"binary_path":             "(进程内置)",
		"binary_exists":           true,
		"binary_version":          "neutron-inprocess",
		"templates_dir":           "PoC 库（PG pocs 表，扫描前物化）",
		"templates_exists":        true,
		"template_count":          count,
		"custom_templates_exists": false,
		"custom_template_count":   0,
		"auto_update":             false,
		"update_interval_hours":   0,
		"interactsh":              false,
		"warnings": []string{
			"内置 neutron 进程内引擎：模板来自模板仓同步进 PoC 库，扫描前自动物化，无需下载或更新",
		},
	}
}

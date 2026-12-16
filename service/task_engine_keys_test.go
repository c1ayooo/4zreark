package service

import (
	"context"
	"reflect"
	"testing"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/models"
)

// TestStampEngineKeysKeepsExplicitValues 盖章规则：任务级显式 key 优先，
// 已设置的不被 sources 表/全局配置解析结果覆盖；空字段才补。
func TestStampEngineKeysKeepsExplicitValues(t *testing.T) {
	oldKeys := engineKeysForStamp
	defer func() { engineKeysForStamp = oldKeys }()
	engineKeysForStamp = func(context.Context) map[string]string {
		return map[string]string{
			"fofa":           "resolved-fofa",
			"hunter":         "resolved-hunter",
			"quake":          "resolved-quake",
			"zoomeye":        "resolved-zoomeye",
			"shodan":         "resolved-shodan",
			"securitytrails": "resolved-st",
		}
	}

	cfg := models.TaskConfig{FofaKey: "user-explicit-fofa"}
	stampEngineKeys(context.Background(), &cfg)

	if cfg.FofaKey != "user-explicit-fofa" {
		t.Fatalf("任务级显式 fofa key 不应被覆盖，实际 %q", cfg.FofaKey)
	}
	for field, want := range map[string]string{
		"HunterKey":         "resolved-hunter",
		"QuakeKey":          "resolved-quake",
		"ZoomeyeKey":        "resolved-zoomeye",
		"ShodanKey":         "resolved-shodan",
		"SecurityTrailsKey": "resolved-st",
	} {
		if got := reflect.ValueOf(cfg).FieldByName(field).String(); got != want {
			t.Fatalf("%s 盖章后应为 %q，实际 %q", field, want, got)
		}
	}
}

// TestStampEngineKeysNoSourceNoWrite 解析不到的引擎不写空串，
// 避免把 omitempty 字段盖章成空值污染任务配置。
func TestStampEngineKeysNoSourceNoWrite(t *testing.T) {
	oldKeys := engineKeysForStamp
	defer func() { engineKeysForStamp = oldKeys }()
	engineKeysForStamp = func(context.Context) map[string]string {
		return map[string]string{"fofa": "resolved-fofa"}
	}

	cfg := models.TaskConfig{}
	stampEngineKeys(context.Background(), &cfg)
	if cfg.FofaKey != "resolved-fofa" {
		t.Fatalf("fofa key 应盖章，实际 %q", cfg.FofaKey)
	}
	if cfg.HunterKey != "" || cfg.SecurityTrailsKey != "" {
		t.Fatal("解析不到的引擎不应写值")
	}
}

// TestTaskConfigEngineKeyJSONTags 任务级 key 随任务下发走 JSON（worker API），
// 标签写错等于 key 静默丢失，这里锁死。
func TestTaskConfigEngineKeyJSONTags(t *testing.T) {
	want := map[string]string{
		"FofaKey":           "fofa_key",
		"HunterKey":         "hunter_key",
		"QuakeKey":          "quake_key",
		"ZoomeyeKey":        "zoomeye_key",
		"ShodanKey":         "shodan_key",
		"SecurityTrailsKey": "securitytrails_key",
	}
	typ := reflect.TypeOf(models.TaskConfig{})
	for name, tag := range want {
		f, ok := typ.FieldByName(name)
		if !ok {
			t.Fatalf("TaskConfig 缺少字段 %s", name)
		}
		if got := f.Tag.Get("json"); got != tag+",omitempty" {
			t.Fatalf("字段 %s 的 json 标签应为 %q，实际 %q", name, tag+",omitempty", got)
		}
		if got := f.Tag.Get("bson"); got != tag+",omitempty" {
			t.Fatalf("字段 %s 的 bson 标签应为 %q，实际 %q", name, tag+",omitempty", got)
		}
	}
}

// TestEngineSourcesForTaskSecurityTrailsChain 锁定 securitytrails 的流转链：
// 任务级 key 进 engineKeys（最终落入 SubdomainEngineKeys → activeScanner →
// reconsub.Options.SecurityTrailsKey），但它不是 spacemap 引擎，不得混进 APISources。
func TestEngineSourcesForTaskSecurityTrailsChain(t *testing.T) {
	oldKeys := engineKeysForStamp
	defer func() { engineKeysForStamp = oldKeys }()
	engineKeysForStamp = func(context.Context) map[string]string { return map[string]string{} }

	e := &TaskExecutor{}
	task := &models.Task{Config: models.TaskConfig{
		FofaKey:           "task-fofa",
		SecurityTrailsKey: "task-st",
		// 用户源列表里混进 securitytrails：应被跳过而非报错
		ThirdPartySources: []string{"fofa", "securitytrails"},
	}}
	enabled, sources, keys := e.engineSourcesForTask(context.Background(), task)
	if !enabled {
		t.Fatal("配了 fofa key 时应启用引擎")
	}
	for _, s := range sources {
		if s == "securitytrails" {
			t.Fatal("securitytrails 不是 spacemap 引擎，不应进 APISources")
		}
	}
	if len(sources) != 1 || sources[0] != "fofa" {
		t.Fatalf("APISources 应只有 fofa，实际 %v", sources)
	}
	if keys["securitytrails"] != "task-st" {
		t.Fatalf("securitytrails key 应进 key map 透传给被动源，实际 %q", keys["securitytrails"])
	}
	if keys["fofa"] != "task-fofa" {
		t.Fatalf("任务级 fofa key 应优先，实际 %q", keys["fofa"])
	}
}

// TestBuildCollectionConfigInjectsEngine 信息收集预设此前不接引擎：
// engineSourcesForTask 算好的三件套必须原样注入 PipelineConfig，
// 且 DefaultPipelineConfig + CollectionModuleSet 的既有模块行为不变。
func TestBuildCollectionConfigInjectsEngine(t *testing.T) {
	if config.Loaded() == nil {
		config.LoadConfig("../config/config.yaml")
	}
	task := &models.Task{Config: models.TaskConfig{FofaKey: "k"}}
	cfg := buildCollectionConfig(task, true, []string{"fofa", "quake"},
		map[string]string{"fofa": "k", "quake": "q"})
	if !cfg.SubdomainEnableAPI {
		t.Fatal("collection 预设应注入 SubdomainEnableAPI")
	}
	if !reflect.DeepEqual(cfg.SubdomainAPISources, []string{"fofa", "quake"}) {
		t.Fatalf("collection 预设应注入 APISources，实际 %v", cfg.SubdomainAPISources)
	}
	if cfg.SubdomainEngineKeys["fofa"] != "k" || cfg.SubdomainEngineKeys["quake"] != "q" {
		t.Fatalf("collection 预设应注入 EngineKeys，实际 %v", cfg.SubdomainEngineKeys)
	}
	if !cfg.SubdomainScan || !cfg.WebCrawler || !cfg.Fingerprint {
		t.Fatal("collection 模块集行为不应改变")
	}
	if cfg.VulnScan {
		t.Fatal("collection 预设默认不开漏洞扫描")
	}
}

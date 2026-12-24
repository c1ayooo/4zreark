package service

// 内置关注产品库种子（P07 原型 7 大分类 22 组，intel-module 契约 §A.8 / §C.8）。
//
// 为什么用嵌入式 Go 数据而不是把词条写进 migration_watch_products.sql：
// 词条是业务口径（AGENTS §4.6 关联「命中我方资产」），随代码演进、由单测守护
// （watch_seed_test.go 校验 22 组 / 7 分类 / 词条准入门槛）；迁移文件是 DB 代理的
// 结构契约，只落表结构与两个示例组。运行期由 WatchService.EnsureBuiltinSeed
// 幂等换入（ON CONFLICT DO NOTHING / DO UPDATE），apply_all.sh 与运行期加载
// 双路径都安全。
//
// 词条类型：zh=中文名 / en=英文名 / pinyin=拼音 / alias=别名（含产品线、路径词）。
// 词条准入门槛见 watchWordOK（≥2 字符且非纯数字）——种子数据必须遵守，
// 否则匹配引擎会在 EnsureBuiltinSeed 里拒绝该词。

import (
	"context"
	"fmt"
	"log"
	"sort"
	"time"
)

// watchSeedWord 是一个词条及类型。
type watchSeedWord struct {
	Word string
	Type string // zh/en/pinyin/alias
}

// watchSeedGroup 是一个内置产品分组。
type watchSeedGroup struct {
	Slug      string
	Name      string
	Category  string // 7 大分类（P07）
	PathLabel string // URL 特征提示
	Core      bool
	Sort      int
	Words     []watchSeedWord
}

// watchSeedCategorySort 是分类在 P07 芯片里的呈现顺序（仅种子装载的 sort 用）。
var watchSeedCategoryOrder = []string{
	"国产 OA / ERP",
	"网安与边界设备",
	"安防与物联网",
	"中间件与云原生",
	"AI 与低代码",
	"建站与通用组件",
	"行业与运维系统",
}

// wsw 构造词条的简写。
func wsw(word, typ string) watchSeedWord { return watchSeedWord{Word: word, Type: typ} }

// watchSeedGroups 返回内置产品库种子（22 组）。新增组/词条直接追加本表，
// EnsureBuiltinSeed 会幂等换入；删除词条不主动清库（保留历史命中语义）。
func watchSeedGroups() []watchSeedGroup {
	return []watchSeedGroup{
		// ── 国产 OA / ERP（7 组）──────────────────────────────────────────
		{
			Slug: "yonyou", Name: "用友全系 ERP / OA", Category: "国产 OA / ERP",
			PathLabel: "/oa /erp /nccloud", Core: true, Sort: 10,
			Words: []watchSeedWord{
				wsw("用友", "zh"), wsw("用友nc", "alias"), wsw("用友u8", "alias"),
				wsw("用友云", "alias"), wsw("yonyou", "en"), wsw("yongyou", "pinyin"),
				wsw("ufida", "alias"), wsw("nccloud", "alias"), wsw("nc cloud", "alias"),
				wsw("u8cloud", "alias"), wsw("grp-u8", "alias"), wsw("yonbip", "alias"),
				wsw("iuap", "alias"),
			},
		},
		{
			Slug: "fanwei", Name: "泛微 OA 全系", Category: "国产 OA / ERP",
			PathLabel: "/weaver /ecology", Core: true, Sort: 20,
			Words: []watchSeedWord{
				wsw("泛微", "zh"), wsw("泛微oa", "alias"), wsw("weaver", "en"),
				wsw("ecology", "alias"), wsw("e-cology", "alias"), wsw("eoffice", "alias"),
				wsw("e-office", "alias"), wsw("emobile", "alias"), wsw("e-mobile", "alias"),
				wsw("ebridge", "alias"), wsw("e-bridge", "alias"),
			},
		},
		{
			Slug: "zhiyuan-oa", Name: "致远互联 OA", Category: "国产 OA / ERP",
			PathLabel: "/seeyon", Core: true, Sort: 30,
			Words: []watchSeedWord{
				wsw("致远", "zh"), wsw("致远oa", "alias"), wsw("致远互联", "alias"),
				wsw("致远a8", "alias"), wsw("致远a6", "alias"), wsw("致远v5", "alias"),
				wsw("seeyon", "en"), wsw("zhiyuan", "pinyin"),
			},
		},
		{
			Slug: "wanhu-lanling", Name: "万户 / 蓝凌 OA", Category: "国产 OA / ERP",
			PathLabel: "/ezoffice /ekp", Core: true, Sort: 40,
			Words: []watchSeedWord{
				wsw("万户", "zh"), wsw("万户网络", "alias"), wsw("wanhu", "en"),
				wsw("ezoffice", "alias"), wsw("蓝凌", "zh"), wsw("landray", "en"),
				wsw("lansum", "alias"), wsw("ekp", "alias"), wsw("蓝凌ekp", "alias"),
				wsw("lanling", "pinyin"),
			},
		},
		{
			Slug: "tongda-oa", Name: "通达 / 红帆 / 九思国产协同 OA", Category: "国产 OA / ERP",
			PathLabel: "/oa /ioffice", Core: true, Sort: 50,
			Words: []watchSeedWord{
				wsw("通达", "zh"), wsw("通达oa", "alias"), wsw("tongda", "en"),
				wsw("tongda2000", "alias"), wsw("红帆", "zh"), wsw("hongfan", "en"),
				wsw("ioffice", "alias"), wsw("九思", "zh"), wsw("jiusi", "pinyin"),
				wsw("华天动力", "alias"), wsw("huatian", "alias"),
			},
		},
		{
			Slug: "kingdee", Name: "金蝶全系（云星空 / EAS / Apusic）", Category: "国产 OA / ERP",
			PathLabel: "/kingdee /k3cloud", Core: true, Sort: 60,
			Words: []watchSeedWord{
				wsw("金蝶", "zh"), wsw("kingdee", "en"), wsw("jindie", "pinyin"),
				wsw("金蝶云星空", "alias"), wsw("金蝶k3", "alias"), wsw("k3cloud", "alias"),
				wsw("金蝶eas", "alias"), wsw("金蝶云苍穹", "alias"), wsw("金蝶天燕", "alias"),
				wsw("apusic", "alias"), wsw("云之家", "alias"), wsw("yunzhijia", "pinyin"),
				wsw("cosmic", "alias"),
			},
		},
		{
			Slug: "guochan-erp", Name: "国产 ERP / CRM / 政企软件", Category: "国产 OA / ERP",
			PathLabel: "/erp /crm", Core: true, Sort: 70,
			Words: []watchSeedWord{
				wsw("浪潮", "zh"), wsw("inspur", "en"), wsw("langchao", "pinyin"),
				wsw("浪潮gs", "alias"), wsw("明源云", "zh"), wsw("mingyuan", "pinyin"),
				wsw("明源erp", "alias"), wsw("鼎捷", "zh"), wsw("digiwin", "en"),
				wsw("汉得", "zh"), wsw("hande", "pinyin"), wsw("金现代", "alias"),
				wsw("孚盟云", "alias"),
			},
		},
		// ── 网安与边界设备（3 组）────────────────────────────────────────
		{
			Slug: "sangfor", Name: "深信服全系", Category: "网安与边界设备",
			PathLabel: "/sangfor", Core: true, Sort: 80,
			Words: []watchSeedWord{
				wsw("深信服", "zh"), wsw("sangfor", "en"), wsw("shenxinfu", "pinyin"),
				wsw("深信服ac", "alias"), wsw("深信服af", "alias"), wsw("深信服edr", "alias"),
				wsw("atrust", "alias"),
			},
		},
		{
			Slug: "huawei-h3c", Name: "华为 / 新华三网络与边界", Category: "网安与边界设备",
			PathLabel: "/usg", Core: false, Sort: 90,
			Words: []watchSeedWord{
				wsw("华为", "zh"), wsw("huawei", "en"), wsw("新华三", "zh"),
				wsw("h3c", "en"), wsw("xinhuasan", "pinyin"), wsw("usg", "alias"),
				wsw("usg6000", "alias"),
			},
		},
		{
			Slug: "qixin-sec", Name: "奇安信 / 天融信 / 山石网科", Category: "网安与边界设备",
			PathLabel: "/qianxin", Core: true, Sort: 100,
			Words: []watchSeedWord{
				wsw("奇安信", "zh"), wsw("qianxin", "en"), wsw("天融信", "zh"),
				wsw("topsec", "en"), wsw("山石网科", "zh"), wsw("hillstone", "en"),
				wsw("启明星辰", "zh"), wsw("venustech", "en"), wsw("绿盟", "zh"),
				wsw("nsfocus", "en"), wsw("网康", "alias"), wsw("网神", "alias"),
			},
		},
		// ── 安防与物联网（3 组）──────────────────────────────────────────
		{
			Slug: "hikvision", Name: "海康威视", Category: "安防与物联网",
			PathLabel: "/hikvision /webapp", Core: true, Sort: 110,
			Words: []watchSeedWord{
				wsw("海康威视", "zh"), wsw("海康", "alias"), wsw("hikvision", "en"),
				wsw("hik", "alias"), wsw("ivms", "alias"), wsw("萤石", "zh"),
				wsw("ezviz", "en"), wsw("haikang", "pinyin"),
			},
		},
		{
			Slug: "dahua", Name: "大华股份", Category: "安防与物联网",
			PathLabel: "/dahua", Core: true, Sort: 120,
			Words: []watchSeedWord{
				wsw("大华", "zh"), wsw("大华股份", "alias"), wsw("dahua", "en"),
				wsw("dahuatech", "alias"), wsw("乐橙", "zh"), wsw("lechange", "pinyin"),
				wsw("imou", "alias"), wsw("dahuadss", "alias"),
			},
		},
		{
			Slug: "iot-av", Name: "物联网与智能安防设备", Category: "安防与物联网",
			PathLabel: "/uniview /ruijie", Core: false, Sort: 130,
			Words: []watchSeedWord{
				wsw("宇视", "zh"), wsw("uniview", "en"), wsw("天地伟业", "zh"),
				wsw("tiandy", "en"), wsw("锐捷", "zh"), wsw("ruijie", "en"),
				wsw("reyee", "alias"), wsw("东方网力", "zh"), wsw("netposa", "en"),
			},
		},
		// ── 中间件与云原生（2 组）────────────────────────────────────────
		{
			Slug: "cn-middleware", Name: "国产中间件（东方通 / 宝兰德）", Category: "中间件与云原生",
			PathLabel: "/tongweb", Core: true, Sort: 140,
			Words: []watchSeedWord{
				wsw("东方通", "zh"), wsw("tongtech", "en"), wsw("tongweb", "alias"),
				wsw("宝兰德", "zh"), wsw("baolande", "pinyin"), wsw("bes", "alias"),
				wsw("中创中间件", "zh"), wsw("infracreate", "en"),
			},
		},
		{
			Slug: "cloudnative", Name: "云原生与 DevOps 平台", Category: "中间件与云原生",
			PathLabel: "/k8s /rancher", Core: false, Sort: 150,
			Words: []watchSeedWord{
				wsw("kubernetes", "en"), wsw("k8s", "alias"), wsw("docker", "en"),
				wsw("rancher", "en"), wsw("harbor", "en"), wsw("nacos", "en"),
				wsw("prometheus", "en"), wsw("grafana", "en"), wsw("jenkins", "en"),
				wsw("gitlab", "en"),
			},
		},
		// ── AI 与低代码（2 组）───────────────────────────────────────────
		{
			Slug: "ai-llm", Name: "AI 与大模型平台", Category: "AI 与低代码",
			PathLabel: "/ollama /dify", Core: true, Sort: 160,
			Words: []watchSeedWord{
				wsw("ollama", "en"), wsw("comfyui", "en"), wsw("open-webui", "alias"),
				wsw("openai", "en"), wsw("dify", "en"), wsw("fastgpt", "alias"),
				wsw("ragflow", "en"), wsw("xinference", "en"), wsw("oneapi", "alias"),
				wsw("langchain", "en"),
			},
		},
		{
			Slug: "lowcode", Name: "低代码与表单平台", Category: "AI 与低代码",
			PathLabel: "/jiandaoyun /yida", Core: true, Sort: 170,
			Words: []watchSeedWord{
				wsw("简道云", "zh"), wsw("jiandaoyun", "pinyin"), wsw("宜搭", "zh"),
				wsw("yida", "pinyin"), wsw("明道云", "zh"), wsw("mingdao", "pinyin"),
				wsw("氚云", "zh"), wsw("chuanyun", "pinyin"), wsw("活字格", "zh"),
				wsw("huozige", "pinyin"), wsw("织信", "zh"), wsw("informat", "en"),
			},
		},
		// ── 建站与通用组件（2 组）────────────────────────────────────────
		{
			Slug: "cms", Name: "建站 CMS 与博客系统", Category: "建站与通用组件",
			PathLabel: "/dedecms /wp-admin", Core: true, Sort: 180,
			Words: []watchSeedWord{
				wsw("织梦", "zh"), wsw("dedecms", "en"), wsw("帝国cms", "zh"),
				wsw("empirecms", "en"), wsw("wordpress", "en"), wsw("zblog", "en"),
				wsw("typecho", "en"), wsw("phpcms", "en"), wsw("joomla", "en"),
				wsw("drupal", "en"), wsw("pbootcms", "en"),
			},
		},
		{
			Slug: "javacommon", Name: "Java 通用组件与框架", Category: "建站与通用组件",
			PathLabel: "/actuator /jmx", Core: true, Sort: 190,
			Words: []watchSeedWord{
				wsw("fastjson", "en"), wsw("jackson", "en"), wsw("shiro", "en"),
				wsw("struts2", "en"), wsw("struts", "en"), wsw("spring", "en"),
				wsw("springboot", "alias"), wsw("spring boot", "alias"),
				wsw("springcloud", "alias"), wsw("log4j", "en"), wsw("xstream", "en"),
			},
		},
		// ── 行业与运维系统（3 组）────────────────────────────────────────
		{
			Slug: "ops-monitor", Name: "运维监控与堡垒机", Category: "行业与运维系统",
			PathLabel: "/zabbix /jumpserver", Core: false, Sort: 200,
			Words: []watchSeedWord{
				wsw("zabbix", "en"), wsw("jumpserver", "en"), wsw("堡垒机", "zh"),
				wsw("graylog", "en"), wsw("sentry", "en"), wsw("夜莺", "zh"),
				wsw("nightingale", "en"), wsw("n9e", "alias"), wsw("spug", "en"),
			},
		},
		{
			Slug: "industry-his", Name: "医疗行业系统", Category: "行业与运维系统",
			PathLabel: "/his /lis", Core: false, Sort: 210,
			Words: []watchSeedWord{
				wsw("卫宁健康", "zh"), wsw("卫宁", "alias"), wsw("winning", "en"),
				wsw("东软", "zh"), wsw("neusoft", "en"), wsw("东华软件", "zh"),
				wsw("dhcc", "alias"), wsw("嘉和美康", "zh"), wsw("jiahe", "pinyin"),
				wsw("医院信息系统", "alias"),
			},
		},
		{
			Slug: "industry-fin", Name: "金融与政务行业系统", Category: "行业与运维系统",
			PathLabel: "/hundsun /kingdom", Core: false, Sort: 220,
			Words: []watchSeedWord{
				wsw("金证", "zh"), wsw("kingdom", "en"), wsw("恒生电子", "zh"),
				wsw("hundsun", "en"), wsw("hengsheng", "pinyin"), wsw("方正国际", "zh"),
				wsw("太极", "zh"), wsw("taiji", "pinyin"), wsw("中科软", "zh"),
				wsw("sinosoft", "en"),
			},
		},
	}
}

// EnsureBuiltinSeed 把种子幂等换入 watch_product_groups / watch_product_words：
// 分组元数据 DO UPDATE（跟随代码口径），词条 DO NOTHING（不覆盖运行期手工增补）。
// 由 main 装配在数据层就绪后调用一次；apply_all.sh 的迁移种子同样幂等，双路径安全。
// 词条不满足 watchWordOK 准入门槛的（<2 字符 / 纯数字）在装载前丢弃并记日志。
func (s *WatchService) EnsureBuiltinSeed(ctx context.Context) error {
	r, err := s.store()
	if err != nil {
		return err
	}
	for _, g := range watchSeedGroups() {
		tag, err := r.Pool().Exec(ctx, `
			INSERT INTO watch_product_groups (slug, name, category, path_label, core, sort)
			VALUES ($1,$2,$3,$4,$5,$6)
			ON CONFLICT (slug) DO UPDATE SET
				name = EXCLUDED.name, category = EXCLUDED.category,
				path_label = EXCLUDED.path_label, core = EXCLUDED.core,
				sort = EXCLUDED.sort, updated_at = now()`,
			g.Slug, g.Name, g.Category, g.PathLabel, g.Core, g.Sort)
		if err != nil {
			return fmt.Errorf("内置产品分组 %s 换入失败: %w", g.Slug, err)
		}
		_ = tag
		for _, w := range g.Words {
			if !watchWordOK(w.Word) {
				log.Printf("[WatchSeed] 内置词条 %q 不满足准入门槛（≥2 字符且非纯数字），跳过", w.Word)
				continue
			}
			if _, err := r.Pool().Exec(ctx, `
				INSERT INTO watch_product_words (group_id, word, word_type)
				SELECT id, $2, $3 FROM watch_product_groups WHERE slug = $1
				ON CONFLICT (group_id, word) DO NOTHING`,
				g.Slug, w.Word, w.Type); err != nil {
				return fmt.Errorf("内置产品分组 %s 词条 %q 换入失败: %w", g.Slug, w.Word, err)
			}
		}
	}
	log.Printf("[WatchSeed] 内置产品库种子已就绪：%d 组", len(watchSeedGroups()))
	return nil
}

// EnsureBuiltinSeedTimeout 是种子装载的上下文上限（一次性批量写入）。
const EnsureBuiltinSeedTimeout = 30 * time.Second

// watchSeedCategories 返回去重后的分类清单（按 P07 顺序，便于上层展示）。
func watchSeedCategories() []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(watchSeedCategoryOrder))
	for _, g := range watchSeedGroups() {
		if !seen[g.Category] {
			seen[g.Category] = true
			out = append(out, g.Category)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return categoryOrder(out[i]) < categoryOrder(out[j])
	})
	return out
}

// categoryOrder 按种子声明的顺序给分类排位；未知分类排最后。
func categoryOrder(c string) int {
	for i, want := range watchSeedCategoryOrder {
		if want == c {
			return i
		}
	}
	return len(watchSeedCategoryOrder)
}

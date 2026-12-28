package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/c1ayooo/4zreark/repo"
)

// SentinelSkill 是审计技能：一段可复用的检查清单 + 检索顺序。
//
// 定位：skill 只影响「看什么、按什么顺序看」，不改变工具权限、不改变判定枚举。
// 技能按需调用、没有默认技能：对话工作台与判定链路都只在「显式指定 / 会话绑定 / 信号命中」
// 之一成立时才把它注入系统提示，用的是同一份清单，保证「人看到的解释」和「机器下的结论」
// 用的是同一套检查项；没有任何路径会回退到某个默认技能。
//
// 信号（Signals / PathSignals）是技能自带的数据，也是确定性选择器判断「该不该用这个技能」
// 的唯一依据（见 sentinel_skill_select.go）：词信号命中代码文本、路径信号命中变更文件路径。
// 没有信号的技能只能被显式指定。
//
// 存储从编译期常量迁到了 sentinel_skill 表：界面上要能新增/改检查项，
// 常量做不到；内置的 6 条在首次启动时 seed 进库（连信号一起），之后用户可以改。
type SentinelSkill struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	Desc        string   `json:"desc"`
	Checks      int      `json:"checks"`
	VulnClasses []string `json:"vuln_classes"`
	// Prompt 是真正的注入内容。列表接口不下发，编辑接口才返回。
	Prompt  string `json:"prompt,omitempty"`
	Builtin bool   `json:"builtin"`
	Enabled bool   `json:"enabled"`
	Sort    int    `json:"sort"`
	// Signals 是词信号：在提交内容 / 代码文本里不区分大小写命中，如 readObject、反序列化。
	Signals []string `json:"signals"`
	// PathSignals 是路径信号：对变更文件路径不区分大小写匹配，如 *.java、pom.xml、/firmware/。
	PathSignals []string `json:"path_signals"`
}

// builtinSentinelSkills 是首次启动 seed 进库的内置技能。顺序即展示顺序。
//
// 信号与 docs/sql/migration_sentinel_skill_signals.sql 的回填两处同笔：全新库由这里的 seed
// 带入信号，老库由迁移在信号为空时回填（单测 TestBuiltinSkillSignalsMatchMigration 校验一致）。
// 词信号取自原先硬编码的别名表，路径信号按技能性质给出，全部小写。
var builtinSentinelSkills = []SentinelSkill{
	{
		ID:          "java-deser-audit",
		Name:        "Java 反序列化审计",
		Version:     "v1.2",
		Desc:        "readObject / ObjectInputStream / XMLDecoder / gadget 链检索顺序",
		Checks:      5,
		VulnClasses: []string{"DESERIALIZATION", "TYPE_CONFUSION"},
		Prompt: `按以下顺序检查（命中即停，不要展开无关文件）：
1. 找 readObject / readResolve / readExternal 重写，以及 ObjectInputStream.readObject 的调用点；
2. 看反序列化入口是否对外可达（HTTP body、cookie、RPC 参数、MQ 消息）；
3. 找 XMLDecoder / XStream / Jackson enableDefaultTyping 等宽松反序列化配置；
4. 检查是否存在黑名单式防御（resolveClass 白名单才算有效）；
5. 确认 gadget 链起点（commons-collections / fastjson / snakeyaml）是否在依赖里。`,
		Signals: []string{
			"java", "readobject", "readresolve", "objectinputstream", "xmldecoder", "xstream",
			"jackson", "gadget", "fastjson", "commons-collections", "snakeyaml", "deserializ",
			"反序列化", "序列化漏洞",
		},
		PathSignals: []string{"*.java", "pom.xml", "build.gradle"},
	},
	{
		ID:          "php-unserialize",
		Name:        "PHP 反序列化审计",
		Version:     "v1.0",
		Desc:        "__wakeup / __destruct 魔术方法可达性 + POP 链起点",
		Checks:      4,
		VulnClasses: []string{"DESERIALIZATION", "PATH_TRAVERSAL"},
		Prompt: `按以下顺序检查：
1. 找 unserialize() 的入参来源（GET/POST/cookie/缓存/队列）；
2. 找 __wakeup / __destruct / __toString 里可被控制的行为（文件操作、命令执行、SQL）；
3. 串一条从入口到魔术方法的 POP 链，标出每一跳的类与属性；
4. 检查是否用了 allowed_classes 白名单（没有则视为可利用）。`,
		Signals: []string{
			"php", "unserialize", "__wakeup", "__destruct", "__tostring", "__sleep", "pop链", "pop 链",
			"allowed_classes", "魔术方法",
		},
		PathSignals: []string{"*.php", "composer.json"},
	},
	{
		ID:          "binary-oob",
		Name:        "二进制越界定位",
		Version:     "v2.0",
		Desc:        "结合 ASAN 输出定位越界读写点与可控输入路径",
		Checks:      6,
		VulnClasses: []string{"OOB_READ", "OOB_WRITE", "BUFFER_OVERFLOW", "INTEGER_OVERFLOW"},
		Prompt: `按以下顺序检查：
1. 看 memcpy/memmove/strcpy/sprintf 的长度参数是否来自外部输入；
2. 看整数运算（长度计算、乘法、减法）是否有溢出或下溢；
3. 看循环边界与数组下标是否用同一套校验；
4. 回溯可控输入到网络/文件入口的完整路径；
5. 判断是读越界还是写越界，写越界才按高危处理；
6. 给出最小复现输入（数据包/文件偏移）。`,
		Signals: []string{
			"asan", "memcpy", "memmove", "strcpy", "sprintf", "越界", "oob", "溢出", "buffer overflow",
			"缓冲区", "整数溢出", "栈溢出", "堆溢出", "固件逆向崩溃",
		},
		PathSignals: []string{"*.c", "*.cpp", "*.h", "*.hpp", "cmakelists.txt"},
	},
	{
		ID:          "web-auth-audit",
		Name:        "Web 鉴权与注入",
		Version:     "v1.1",
		Desc:        "越权 / 认证绕过 / SQL 与命令注入的入口与可达性",
		Checks:      5,
		VulnClasses: []string{"AUTH_BYPASS", "PRIV_ESC", "INJECTION", "SSRF"},
		Prompt: `按以下顺序检查：
1. 找鉴权中间件/拦截器，确认路由是否真的挂在它下面（漏挂最常见）；
2. 看对象 ID 是否做了归属校验（水平越权）；
3. 看角色/权限判断是否可被请求参数覆盖；
4. 找拼接 SQL / 命令 / 模板的字符串，确认参数是否来自外部；
5. 找服务端发起请求的 URL 参数（SSRF），确认有无内网地址校验。`,
		Signals: []string{
			"越权", "认证绕过", "绕过鉴权", "sql注入", "sql 注入", "命令注入", "ssrf", "auth bypass",
			"鉴权", "未授权", "水平越权", "垂直越权", "权限判断", "注入点",
		},
		// 目录片段统一带前导斜杠（与 iot-firmware 的 /firmware/ 同一写法）：只命中「名字就是这个」的目录，
		// 不会被 /author/ 这类同后缀目录吞掉；单复数是不同的目录名，各列一条。
		PathSignals: []string{
			"*.py", "*.go", "*.rb", "*.php", "*.js", "*.ts", "*.cs", "*.java",
			"/controller/", "/controllers/", "/middleware/", "/auth/", "/router/", "/routers/", "/routes/",
		},
	},
	{
		ID:          "supply-chain",
		Name:        "依赖与供应链",
		Version:     "v1.0",
		Desc:        "依赖升级中的恶意包 / 投毒 / 版本降级",
		Checks:      4,
		VulnClasses: []string{"OTHER", "PRIV_ESC"},
		Prompt: `按以下顺序检查：
1. 看 manifest/lock 变更里是否引入了新包（尤其是名字相近的仿冒包）；
2. 看 install 脚本（postinstall/preinstall）与构建钩子；
3. 看依赖来源是否是私有源或 git 直连（绕过 registry 校验）；
4. 看版本回退是否引入了已知 CVE。`,
		Signals: []string{
			"供应链", "依赖升级", "投毒", "仿冒包", "npm install", "postinstall", "preinstall",
			"manifest", "package-lock", "lock 文件", "私有源",
		},
		// 子串匹配：pipfile / gemfile / dockerfile 连同各自的 .lock / 变体一起命中，
		// 所以不再单列 pipfile.lock、gemfile.lock（同一文件命中两条会白得 10 分）。
		PathSignals: []string{
			"package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
			"requirements.txt", "pyproject.toml", "poetry.lock", "pipfile",
			"go.mod", "go.sum", "cargo.toml", "cargo.lock",
			"gemfile", "composer.json", "composer.lock",
			"build.gradle", "pom.xml", "*.csproj",
			"conanfile.txt", "vcpkg.json", ".github/workflows", "dockerfile",
		},
	},
	{
		ID:          "iot-firmware",
		Name:        "IoT 固件审计",
		Version:     "v1.0",
		Desc:        "命令注入 / 硬编码凭据 / 后门账号",
		Checks:      5,
		VulnClasses: []string{"INJECTION", "AUTH_BYPASS", "INFO_LEAK"},
		Prompt: `按以下顺序检查：
1. 找 system/popen/exec 调用，确认命令字符串是否拼接了外部输入；
2. 找硬编码口令、私钥、云厂商 AK；
3. 找出厂调试账号 / telnetd / 隐藏 CGI；
4. 看 Web 管理接口是否有未授权路径；
5. 看固件升级包校验（签名 / 哈希）。`,
		Signals: []string{
			"固件", "firmware", "iot", "telnetd", "后门账号", "cgi", "路由器", "摄像头", "设备固件",
			"busybox",
		},
		PathSignals: []string{"/firmware/", "busybox", "*.sh", "makefile"},
	},
}

var (
	skillCacheMu  sync.RWMutex
	skillCache    []SentinelSkill
	skillCacheAt  time.Time
	skillCacheTTL = 20 * time.Second
)

// BuiltinSentinelSkills 返回内置技能定义（连信号）的拷贝。给集成测试核对 seed 与迁移的口径用：
// 定义本身不导出，避免调用方绕过技能库直接拿内置清单当「当前技能」。
func BuiltinSentinelSkills() []SentinelSkill {
	out := make([]SentinelSkill, len(builtinSentinelSkills))
	copy(out, builtinSentinelSkills)
	return out
}

// InvalidateSentinelSkillCache 让下一次读取重新查库（增删改后调用）。
func InvalidateSentinelSkillCache() {
	skillCacheMu.Lock()
	skillCache = nil
	skillCacheAt = time.Time{}
	skillCacheMu.Unlock()
}

// builtinSkillRecords 是内置技能的仓储行（连信号），seed 与启动期回填共用同一份。
func builtinSkillRecords() []repo.SkillRecord {
	items := make([]repo.SkillRecord, 0, len(builtinSentinelSkills))
	for i, s := range builtinSentinelSkills {
		items = append(items, repo.SkillRecord{
			ID:          s.ID,
			Name:        s.Name,
			Version:     s.Version,
			Desc:        s.Desc,
			Prompt:      s.Prompt,
			Checks:      s.Checks,
			VulnClasses: s.VulnClasses,
			Builtin:     true,
			Enabled:     true,
			Sort:        i,
			Signals:     s.Signals,
			PathSignals: s.PathSignals,
		})
	}
	return items
}

// SeedSentinelSkills 把内置技能写进库（只补齐缺失的 id，不覆盖用户改动）。
// 启动时调用一次；失败只记日志，不影响进程启动。
func SeedSentinelSkills(ctx context.Context) (int, error) {
	n, err := repo.Default().Chat().SeedSkills(ctx, builtinSkillRecords())
	if err == nil {
		InvalidateSentinelSkillCache()
	}
	return n, err
}

// BackfillBuiltinSkillSignals 是 migration_sentinel_skill_signals.sql 回填段的启动期兜底，
// 紧跟 SeedSentinelSkills 调用。只换二进制、不跑 apply_all 的升级路径上，信号两列由
// EnsureChatSchema 补成空数组、seed 对已有 id 不覆盖，内置技能的信号会一直为空——
// 选择器按信号打分，自动路由会静默失效，技能只能显式指定。这里与迁移同闸（迁移账本
// 首次写入才执行，并替迁移记账）、同回填（只在对应列仍为空时写入）：只做一次，
// 之后用户对信号的改动（包括清空）不会被重启或补跑 apply_all 冲掉。
// 返回实际回填的技能数；失败只记日志，不影响进程启动。
func BackfillBuiltinSkillSignals(ctx context.Context) (int, error) {
	r := repo.Default()
	if r == nil {
		return 0, errors.New("数据层未初始化")
	}
	n, err := r.Chat().EnsureBuiltinSkillSignals(ctx, builtinSkillRecords())
	if err == nil && n > 0 {
		InvalidateSentinelSkillCache()
	}
	return n, err
}

// LoadSentinelSkills 返回全部技能（含停用的，供管理界面用），按 sort 排序。
// 返回的切片是缓存的浅拷贝：技能里的 Signals / PathSignals 与缓存共享，调用方不要就地修改。
func LoadSentinelSkills(ctx context.Context) []SentinelSkill {
	skillCacheMu.RLock()
	if skillCache != nil && time.Since(skillCacheAt) < skillCacheTTL {
		out := make([]SentinelSkill, len(skillCache))
		copy(out, skillCache)
		skillCacheMu.RUnlock()
		return out
	}
	skillCacheMu.RUnlock()

	records, err := listSkillRecords(ctx)
	out := make([]SentinelSkill, 0, len(records))
	if err == nil && len(records) > 0 {
		for _, r := range records {
			out = append(out, skillFromRecord(r))
		}
	} else {
		// 库不可用或还没 seed：用内置清单兜底，保证对话/判定不因技能库故障而瘫痪。
		for i, s := range builtinSentinelSkills {
			item := s
			item.Builtin = true
			item.Enabled = true
			item.Sort = i
			out = append(out, item)
		}
	}

	skillCacheMu.Lock()
	skillCache = out
	skillCacheAt = time.Now()
	skillCacheMu.Unlock()

	cp := make([]SentinelSkill, len(out))
	copy(cp, out)
	return cp
}

// listSkillRecords 读技能表。CLI（cmd/sentinel-eval）与单测可能没有初始化数据层
// （repo.Default() 为 nil）：此时按「读不到」返回错误，由 LoadSentinelSkills 回退内置清单，
// 不能 panic（同 loadLLMRecord）。
func listSkillRecords(ctx context.Context) ([]repo.SkillRecord, error) {
	r := repo.Default()
	if r == nil || r.Pool() == nil {
		return nil, errors.New("数据层未初始化")
	}
	return r.Chat().ListSkills(ctx)
}

// skillFromRecord 把仓储行转成对外结构，保证信号两组永远是非 nil 切片（序列化成 [] 而非 null）。
func skillFromRecord(r repo.SkillRecord) SentinelSkill {
	return SentinelSkill{
		ID:          r.ID,
		Name:        r.Name,
		Version:     r.Version,
		Desc:        r.Desc,
		Prompt:      r.Prompt,
		Checks:      r.Checks,
		VulnClasses: r.VulnClasses,
		Builtin:     r.Builtin,
		Enabled:     r.Enabled,
		Sort:        r.Sort,
		Signals:     nonNilStrings(r.Signals),
		PathSignals: nonNilStrings(r.PathSignals),
	}
}

// SentinelSkillCatalog 返回下发前端的元信息（不含 Prompt）。
func SentinelSkillCatalog() []SentinelSkill {
	return SentinelSkillCatalogCtx(context.Background())
}

// SentinelSkillCatalogCtx 同 SentinelSkillCatalog，但可控制超时。
// 信号两组原样下发：对话页、技能库与外部 agent（MCP sentinel_list_skills）据此判断该用哪个技能。
// 目录是对外契约，在出口处保证信号两组永远是数组（[]）而不是 null，不管技能从哪条路来。
func SentinelSkillCatalogCtx(ctx context.Context) []SentinelSkill {
	all := loadEnabledSentinelSkills(ctx)
	out := make([]SentinelSkill, 0, len(all))
	for _, s := range all {
		item := s
		item.Prompt = ""
		item.Signals = nonNilStrings(item.Signals)
		item.PathSignals = nonNilStrings(item.PathSignals)
		out = append(out, item)
	}
	return out
}

// FindSentinelSkill 按 id 查找可用技能（停用的视为不存在）。
func FindSentinelSkill(id string) (SentinelSkill, bool) {
	id = strings.TrimSpace(id)
	if id == "" {
		return SentinelSkill{}, false
	}
	for _, s := range LoadSentinelSkills(context.Background()) {
		if s.ID == id && s.Enabled {
			return s, true
		}
	}
	return SentinelSkill{}, false
}

// ResolveSkillSelectionForMessage 决定本次对话消息注入哪个技能，并带出「为什么选它」。
//
// 优先级：请求显式指定 > 会话绑定 > 消息文本的词信号命中（≥ skillSelectMinScore）> 不注入。
// 没有默认技能：以上都不成立时返回 ok=false，调用方不注入任何技能。
// Source 是 SkillSourceExplicit（显式指定或会话绑定）或 SkillSourceSignal（按内容自动选中）；
// 自动选中时 Matched 是命中的信号，前端据此展开「已按内容选用」的说明。
//
// 对话文本只走词信号：路径信号匹配的是变更文件路径，消息里没有可靠的路径信息。
func ResolveSkillSelectionForMessage(ctx context.Context, requestedID, boundID, text string) (SkillSelection, bool) {
	enabled := loadEnabledSentinelSkills(ctx)
	find := func(id string) (SentinelSkill, bool) {
		id = strings.TrimSpace(id)
		if id == "" {
			return SentinelSkill{}, false
		}
		for _, s := range enabled {
			if s.ID == id {
				return s, true
			}
		}
		return SentinelSkill{}, false
	}
	if s, ok := find(requestedID); ok {
		return SkillSelection{Skill: s, Matched: []string{}, Source: SkillSourceExplicit}, true
	}
	if s, ok := find(boundID); ok {
		return SkillSelection{Skill: s, Matched: []string{}, Source: SkillSourceExplicit}, true
	}
	sels := selectSkillsForCatalog(enabled, []SkillCodeInput{{Text: text}}, nil, 1)
	if len(sels) == 0 {
		return SkillSelection{}, false
	}
	return sels[0], true
}

// ResolveSkillForMessage 是 ResolveSkillSelectionForMessage 的简化形式。
// auto 为 true 表示这次是按消息内容自动选的，前端据此提示「已按内容选用」。
func ResolveSkillForMessage(ctx context.Context, requestedID, boundID, text string) (SentinelSkill, bool, bool) {
	sel, ok := ResolveSkillSelectionForMessage(ctx, requestedID, boundID, text)
	if !ok {
		return SentinelSkill{}, false, false
	}
	return sel.Skill, true, sel.Source == SkillSourceSignal
}

// skillCatalogFooter 把所有可用技能压成一行一个，随系统提示下发。
// 没有默认技能：模型知道「有哪些技能、怎么才会生效」，才能回答「你能做什么」，
// 并在用户想换领域时建议换哪个。本次没选中任何技能时也照常下发（currentID 为空）。
func skillCatalogFooter(currentID string) string {
	all := SentinelSkillCatalogCtx(context.Background())
	if len(all) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【可用审计技能】（可由内容信号自动匹配、用户手动指定，或由 AI 按意图加载；未注入时按通用审计回答）")
	for _, s := range all {
		mark := " "
		if s.ID == currentID {
			mark = "*"
		}
		b.WriteString("\n" + mark + " " + s.Name + " " + s.Version + "：" + s.Desc)
	}
	b.WriteString("\n（带 * 的是本次已注入的检查清单；用户想换领域时，说明哪个技能更合适；需要换技能时可用 load_skill 工具按技能 ID 加载，ID 用 sentinel_list_skills 查询，每次对话至多加载一个。）")
	return b.String()
}

// SentinelSkillInput 是技能的新增/修改入参。
// yaml tag 与 json 同名：导入 .yaml/.md front-matter 时复用同一套字段。
type SentinelSkillInput struct {
	ID          string   `json:"id" yaml:"id"`
	Name        string   `json:"name" yaml:"name"`
	Version     string   `json:"version" yaml:"version"`
	Desc        string   `json:"desc" yaml:"desc"`
	Prompt      string   `json:"prompt" yaml:"prompt"`
	Checks      int      `json:"checks" yaml:"checks"`
	VulnClasses []string `json:"vuln_classes" yaml:"vuln_classes"`
	Enabled     *bool    `json:"enabled" yaml:"enabled"`
	Sort        int      `json:"sort" yaml:"sort"`
	// Signals 词信号、PathSignals 路径信号：入库前经 normalizeSignals 整理（去空白、小写、去重、限长限量）。
	Signals     []string `json:"signals" yaml:"signals"`
	PathSignals []string `json:"path_signals" yaml:"path_signals"`
}

// 信号上限：单项 64 字符、每组 64 项。再长的「信号」不是信号而是一段话，
// 项数不设限则打分会被单个技能淹没，选择器每次判定也要多扫一堆无效项。
const (
	maxSignalItemLen   = 64
	maxSignalItemCount = 64
)

// normalizeSignals 整理一组信号：去首尾空白、转小写、去重（保留首次出现的顺序）、丢掉空项，
// 并校验上限，超限返回中文错误。匹配大小写不敏感，入库前统一小写——库里的值就是「它会被怎样匹配」。
// 信号内部的空格保留：「sql 注入」「npm install」是短语，压成一个词反而匹配不到。
// 永远返回非 nil 切片。
func normalizeSignals(raw []string, label string) ([]string, error) {
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, item := range raw {
		v := strings.ToLower(strings.TrimSpace(item))
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		if utf8.RuneCountInString(v) > maxSignalItemLen {
			return nil, fmt.Errorf("%s「%s」超过 %d 个字符", label, v, maxSignalItemLen)
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	if len(out) > maxSignalItemCount {
		return nil, fmt.Errorf("%s最多 %d 项（当前 %d 项）", label, maxSignalItemCount, len(out))
	}
	return out, nil
}

// nonNilStrings 把 nil 换成空切片：text[] 两列 NOT NULL，nil 会被 pgx 编码成 NULL 而撞约束。
func nonNilStrings(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// UpsertSentinelSkill 新建或修改技能。内置技能可以改检查项与信号，但不允许改 id。
func UpsertSentinelSkill(ctx context.Context, in SentinelSkillInput) (*SentinelSkill, error) {
	in.ID = strings.TrimSpace(in.ID)
	in.Name = strings.TrimSpace(in.Name)
	in.Prompt = strings.TrimSpace(in.Prompt)
	if in.Name == "" {
		return nil, errors.New("技能名称不能为空")
	}
	if in.Prompt == "" {
		return nil, errors.New("检查项（prompt）不能为空")
	}
	signals, err := normalizeSignals(in.Signals, "词信号")
	if err != nil {
		return nil, err
	}
	pathSignals, err := normalizeSignals(in.PathSignals, "路径信号")
	if err != nil {
		return nil, err
	}
	if in.ID == "" {
		in.ID = "custom-" + repo.NewChatID()[:12]
	}
	if in.Version == "" {
		in.Version = "v1.0"
	}
	if in.Checks <= 0 {
		// 检查项条数没填就按 prompt 里的编号行数估一个，避免界面显示 0。
		in.Checks = countPromptSteps(in.Prompt)
	}

	builtin := false
	if exist, err := repo.Default().Chat().GetSkill(ctx, in.ID); err == nil {
		builtin = exist.Builtin
	}

	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	rec := &repo.SkillRecord{
		ID:          in.ID,
		Name:        in.Name,
		Version:     in.Version,
		Desc:        strings.TrimSpace(in.Desc),
		Prompt:      in.Prompt,
		Checks:      in.Checks,
		VulnClasses: in.VulnClasses,
		Builtin:     builtin,
		Enabled:     enabled,
		Sort:        in.Sort,
		Signals:     signals,
		PathSignals: pathSignals,
	}
	if err := repo.Default().Chat().UpsertSkill(ctx, rec); err != nil {
		return nil, err
	}
	InvalidateSentinelSkillCache()

	out := skillFromRecord(*rec)
	return &out, nil
}

// DeleteSentinelSkill 删除自定义技能；内置技能不允许删除（可停用）。
func DeleteSentinelSkill(ctx context.Context, id string) error {
	rec, err := repo.Default().Chat().GetSkill(ctx, id)
	if err != nil {
		return err
	}
	if rec.Builtin {
		return errors.New("内置技能不能删除，可以停用或改检查项")
	}
	if err := repo.Default().Chat().DeleteSkill(ctx, id); err != nil {
		return err
	}
	InvalidateSentinelSkillCache()
	return nil
}

func countPromptSteps(prompt string) int {
	n := 0
	for _, line := range strings.Split(prompt, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if line[0] >= '1' && line[0] <= '9' {
			n++
		}
	}
	if n == 0 {
		n = 1
	}
	return n
}

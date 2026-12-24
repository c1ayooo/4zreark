package service

import (
	"context"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"

	"github.com/c1ayooo/4zreark/repo"
)

// 资产暴露面排查指纹（intel-module 契约 §C.2/§A.7，AGENTS §3.2-02）。
//
// 为情报实体生成 FOFA / 鹰图（hunter）排查语句：规则拼装（确定性，不依赖模型，
// 可离线测试）＋ 本地语法自检（白名单文法校验器），语句与校验结论一并落
// vuln_intel_exposure_queries（ReplaceQueries 全量换入，幂等）。syntax_valid=false
// 的语句不对前端展示（UI-DESIGN §6.3.1，ListQueries(onlyValid) 同口径过滤）。
//
// 说明：排查语句走纯规则拼装而非 LLM——语句正确性由本地校验器兜底，规则产物
// 每次一致、零成本、可审计；engine/model 列落 "rule" 以区分未来可能的模型产物。
//
// 触发：管理员手动触发（API 代理按契约调 GenerateExposureQueries）＋ 可选定时
// RunScheduled（intel.exposure.enabled 默认 false，硬规则 4；定时器装配归集成
// 修复工，本服务只暴露入口与开关读取）。

// 排查语句引擎枚举（repo 层 vuln_intel_exposure_queries.engine 的白名单口径）。
const (
	ExposureEngineFofa   = "fofa"
	ExposureEngineHunter = "hunter"
)

// exposureModelTag 是规则拼装语句在 model 列的标记（与未来模型产物区分）。
const exposureModelTag = "rule"

// 引擎检索语法的关键词白名单：只生成/只放行官方文档收录的检索字段。
// 本地校验器以此为准——白名单外的字段一律 syntax_valid=false。
var (
	// FOFA 检索字段（fofa.info 官方文档口径的常用子集）。
	fofaQueryKeys = map[string]bool{
		"cve": true, "title": true, "body": true, "header": true, "banner": true,
		"app": true, "product": true, "domain": true, "host": true, "ip": true,
		"port": true, "cert": true, "server": true, "os": true, "protocol": true,
		"country": true, "region": true, "city": true, "org": true,
		"icon_hash": true, "favicon": true, "status": true, "type": true,
	}
	// 鹰图（hunter.qianxin.com）检索字段（官方文档口径的常用子集）。
	hunterQueryKeys = map[string]bool{
		"web.title": true, "web.body": true, "web.icon": true,
		"ip": true, "domain": true, "app.name": true,
		"port": true, "protocol": true, "country": true, "city": true,
	}
)

// 单条语句与子句取值上限：排查语句是短表达式，超限基本是拼接事故。
const (
	exposureMaxQueryLen  = 512
	exposureMaxValueLen  = 200
	exposureMaxClauseLen = 16
)

// IntelExposureService 生成并落库实体的排查语句。
type IntelExposureService struct {
	// 接缝：生产接 repo.Default()；测试注入 fake（离线，不碰库）。
	loadSettings func(context.Context) (map[string]string, error)
	getIntel     func(context.Context, string) (*repo.IntelRow, error)
	replace      func(context.Context, int64, []repo.IntelExposureUpsert) error
	list         func(context.Context, int64, bool) ([]*repo.IntelExposureRow, error)
	listRecent   func(context.Context, int) ([]*repo.IntelRow, error)
}

// NewIntelExposureService 构造排查语句服务。
func NewIntelExposureService() *IntelExposureService {
	s := &IntelExposureService{}
	s.loadSettings = func(ctx context.Context) (map[string]string, error) {
		r := repo.Default()
		if r == nil {
			return nil, errors.New("数据库未就绪")
		}
		return r.Intels().GetSettings(ctx)
	}
	s.getIntel = func(ctx context.Context, vpID string) (*repo.IntelRow, error) {
		r := repo.Default()
		if r == nil {
			return nil, errors.New("数据库未就绪")
		}
		return r.Intels().GetByVPID(ctx, vpID)
	}
	s.replace = func(ctx context.Context, intelID int64, qs []repo.IntelExposureUpsert) error {
		r := repo.Default()
		if r == nil {
			return errors.New("数据库未就绪")
		}
		return r.IntelExposures().ReplaceQueries(ctx, intelID, qs)
	}
	s.list = func(ctx context.Context, intelID int64, onlyValid bool) ([]*repo.IntelExposureRow, error) {
		r := repo.Default()
		if r == nil {
			return nil, errors.New("数据库未就绪")
		}
		return r.IntelExposures().ListQueries(ctx, intelID, onlyValid)
	}
	s.listRecent = func(ctx context.Context, limit int) ([]*repo.IntelRow, error) {
		r := repo.Default()
		if r == nil {
			return nil, errors.New("数据库未就绪")
		}
		rows, _, err := r.Intels().List(ctx, repo.IntelFilter{
			Sort: "created", Page: 1, PageSize: limit, EntitiesOnly: true,
		})
		return rows, err
	}
	return s
}

// exposureEnabled 读定时开关（intel.exposure.enabled，默认 false——定时默认关闭，
// 管理员显式开启；手动触发不受本键限制）。
func (s *IntelExposureService) exposureEnabled(ctx context.Context) (bool, error) {
	load := s.loadSettings
	if load == nil {
		return false, errors.New("排查语句设置读取未接线")
	}
	kv, err := load(ctx)
	if err != nil {
		return false, fmt.Errorf("读取排查语句设置失败: %w", err)
	}
	return kv[intelSettingExposureEnabled] == "true", nil
}

// GenerateExposureQueries 为一条实体生成 FOFA / 鹰图排查语句：规则拼装 →
// 逐条语法自检 → 全量换入 vuln_intel_exposure_queries（契约 §C.2 的对外签名，
// 返回库内全列行，前端按 syntax_valid 过滤展示）。
func (s *IntelExposureService) GenerateExposureQueries(ctx context.Context, vpID string) ([]*repo.IntelExposureRow, error) {
	get := s.getIntel
	if get == nil {
		return nil, errors.New("排查语句实体读取未接线")
	}
	row, err := get(ctx, vpID)
	if err != nil {
		return nil, fmt.Errorf("情报实体不存在（%s）: %w", vpID, err)
	}
	if err := s.persistFor(ctx, row); err != nil {
		return nil, err
	}
	list := s.list
	if list == nil {
		return nil, errors.New("排查语句读取未接线")
	}
	rows, err := list(ctx, row.ID, false)
	if err != nil {
		return nil, fmt.Errorf("读取排查语句失败: %w", err)
	}
	return rows, nil
}

// RunScheduled 是定时入口（默认关闭）：扫最近入库的实体，为还没有排查语句的
// 实体补齐。全量换入语义 + 「有语句即跳过」，重复调度幂等；开关关闭时 no-op。
// 由集成修复工挂接 ticker（GoSafe），本方法只负责开关判断与批处理。
func (s *IntelExposureService) RunScheduled(ctx context.Context, limit int) (int, error) {
	enabled, err := s.exposureEnabled(ctx)
	if err != nil {
		return 0, err
	}
	if !enabled {
		return 0, nil
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	recent := s.listRecent
	if recent == nil {
		return 0, errors.New("排查语句定时扫描未接线")
	}
	rows, err := recent(ctx, limit)
	if err != nil {
		return 0, fmt.Errorf("扫描待排查实体失败: %w", err)
	}
	done := 0
	for _, row := range rows {
		existing, err := s.list(ctx, row.ID, false)
		if err != nil {
			log.Printf("[intel] 排查语句定时：读取既有语句失败 %s: %v", row.VPID, err)
			continue
		}
		if len(existing) > 0 {
			continue // 已有语句（含校验未过的记录）不重复生成
		}
		if err := s.persistFor(ctx, row); err != nil {
			log.Printf("[intel] 排查语句定时：生成失败 %s: %v", row.VPID, err)
			continue
		}
		done++
	}
	return done, nil
}

// persistFor 生成 → 校验 → 全量换入单条实体。
func (s *IntelExposureService) persistFor(ctx context.Context, row *repo.IntelRow) error {
	qs := buildExposureQueries(row)
	replace := s.replace
	if replace == nil {
		return errors.New("排查语句写入未接线")
	}
	if err := replace(ctx, row.ID, qs); err != nil {
		return fmt.Errorf("保存排查语句失败: %w", err)
	}
	valid := 0
	for _, q := range qs {
		if q.SyntaxValid {
			valid++
		}
	}
	log.Printf("[intel] 排查语句已更新 %s: 生成 %d 条，语法通过 %d 条", firstNonEmptyString(row.VPID, row.CVE, row.UniqueKey), len(qs), valid)
	return nil
}

// ---------------------------------------------------------------- 规则拼装

var exposureCVEPattern = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,7}`)

// buildExposureQueries 从实体字段规则拼装排查语句（纯函数，可离线测试）：
//   - 有 CVE → FOFA cve="CVE-…"（FOFA 支持 CVE 直检；鹰图无对应字段不硬造）；
//   - 标题/富化影响面可提取产品词 → FOFA title= / product=，鹰图 web.title=。
//
// 产出的每条语句都要过 validateExposureQuery；规则产物理论上恒通过，
// 校验仍不可绕过（证据先于结论，硬规则 5 的同款保守姿态）。
func buildExposureQueries(row *repo.IntelRow) []repo.IntelExposureUpsert {
	out := make([]repo.IntelExposureUpsert, 0, 4)

	cve := exposureCVEOf(row)
	if cve != "" {
		out = append(out, exposureEngineQuery(ExposureEngineFofa, fmt.Sprintf(`cve="%s"`, cve)))
	}

	if kw := exposureProductKeyword(row.Title, row.Affected); kw != "" {
		out = append(out, exposureEngineQuery(ExposureEngineFofa, fmt.Sprintf(`title="%s"`, kw)))
		if product := exposureAffectedProduct(row.Affected); product != "" && product != kw {
			out = append(out, exposureEngineQuery(ExposureEngineFofa, fmt.Sprintf(`product="%s"`, product)))
		}
		out = append(out, exposureEngineQuery(ExposureEngineHunter, fmt.Sprintf(`web.title="%s"`, kw)))
	}

	// 校验收口：规则产物也逐条自检，未过的带原因落库（前端不展示）。
	for i, q := range out {
		if ok, note := validateExposureQuery(q.Engine, q.Query); ok {
			out[i].SyntaxValid = true
		} else {
			out[i].InvalidNote = note
		}
		out[i].Model = exposureModelTag
	}
	return out
}

// exposureEngineQuery 组装一条语句（校验字段在 buildExposureQueries 收口统一填）。
func exposureEngineQuery(engine, query string) repo.IntelExposureUpsert {
	return repo.IntelExposureUpsert{Engine: engine, Query: query, Model: exposureModelTag}
}

// exposureCVEOf 取实体的 CVE 编号：优先 cve 列，其次标题/唯一键/参考链接里的
// 首个 CVE 字样（外部源常见「标题带 CVE、列未回填」的形态）。
func exposureCVEOf(row *repo.IntelRow) string {
	for _, s := range []string{row.CVE, row.Title, row.UniqueKey, strings.Join(row.References, " ")} {
		if m := exposureCVEPattern.FindString(s); m != "" {
			return strings.ToUpper(m)
		}
	}
	return ""
}

var (
	// 版本号与比较符：受影响产品描述里的 2.15.0、<=、v1、< 2.x、孤立年份/版本
	// 数字（129、2024）等。产品名内嵌的数字（Log4j2）不触界，不会被剥离。
	exposureVerPattern = regexp.MustCompile(`(?i)\bv?\d+(\.\d+)+|\bversion\b|[<>=]+|\b\d+\b`)
	// 标题里的中文段：产品名通常在首个中文词之前（外部源标题如
	// "Apache HTTP Server 路径遍历漏洞"）。
	exposureCJKPattern = regexp.MustCompile(`[\p{Han}]+`)
)

// exposureProductKeyword 提取排查用产品词：先试富化影响面首项，再从标题取
// 最长 ASCII 词组。取不到返回空串（不硬造语句）。
func exposureProductKeyword(title string, affected []string) string {
	if kw := exposureAffectedProduct(affected); kw != "" {
		return kw
	}
	return exposureASCIITitle(title)
}

// exposureAffectedProduct 清洗富化影响面首项为产品词（去版本号与比较符）。
func exposureAffectedProduct(affected []string) string {
	for _, item := range affected {
		kw := exposureASCIITitle(item)
		if kw != "" {
			return kw
		}
	}
	return ""
}

// exposureASCIITitle 取文本中最长的一段 ASCII 产品词：截掉中文段与版本号，
// 归一空白，3~48 字符才算有效（太短误报面大，太长是句子不是产品词）。
func exposureASCIITitle(text string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return ""
	}
	ascii := exposureCJKPattern.ReplaceAllString(text, " ")
	ascii = exposureVerPattern.ReplaceAllString(ascii, " ")

	best := ""
	for _, part := range strings.FieldsFunc(ascii, func(r rune) bool {
		return r == '·' || r == '|' || r == ',' || r == '，' || r == '、' || r == '(' || r == ')' || r == '（' || r == '）'
	}) {
		// 剥离版本/CJK 后残留的双空格归一成单空格（语句取值里的空白归一）。
		part = strings.Join(strings.Fields(strings.TrimSpace(part)), " ")
		part = strings.Trim(part, " -_/+.")
		// 过滤明显的非产品词：纯数字、单个字母、常见噪音词。
		switch {
		case len(part) < 3, len(part) > 48:
			continue
		case strings.EqualFold(part, "cve"), strings.EqualFold(part, "the"), strings.EqualFold(part, "and"):
			continue
		}
		if !exposureHasASCIILetter(part) {
			continue
		}
		if len(part) > len(best) {
			best = part
		}
	}
	if best != "" {
		best = strings.ReplaceAll(best, `"`, "") // 取值不允许内嵌双引号
	}
	return best
}

func exposureHasASCIILetter(s string) bool {
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- 语法自检

// exposureClausePattern 是「字段="取值"」子句的文法：字段限定小写字母/下划线/点
// （两引擎的字段形态），取值必须双引号包裹且不含双引号、反斜杠与控制字符。
var exposureClausePattern = regexp.MustCompile(`^\s*([a-z][a-z0-9_.]*)\s*=\s*"([^"\\]*)"\s*$`)

// validateExposureQuery 本地语法自检（不发包、不联网）：
//   - 引擎枚举、总长、控制字符与括号/分号/反引号黑名单；
//   - 按 && / || 拆子句，每条必须命中「字段="取值"」文法且字段在引擎白名单内。
//
// 返回 (是否通过, 未通过原因)。校验通过才允许前端展示（UI-DESIGN §6.3.1）。
func validateExposureQuery(engine, query string) (bool, string) {
	engine = strings.ToLower(strings.TrimSpace(engine))
	if engine != ExposureEngineFofa && engine != ExposureEngineHunter {
		return false, "引擎只支持 fofa / hunter"
	}
	query = strings.TrimSpace(query)
	if query == "" {
		return false, "语句为空"
	}
	if len(query) > exposureMaxQueryLen {
		return false, fmt.Sprintf("语句超过 %d 字符上限", exposureMaxQueryLen)
	}
	for _, r := range query {
		if r < 0x20 || r == 0x7f {
			return false, "语句包含控制字符"
		}
	}
	for bad, why := range map[rune]string{
		'(': "不允许括号分组", ')': "不允许括号分组",
		';': "不允许分号", '`': "不允许反引号", '\\': "不允许反斜杠转义",
	} {
		if strings.ContainsRune(query, bad) {
			return false, why
		}
	}

	keys := fofaQueryKeys
	if engine == ExposureEngineHunter {
		keys = hunterQueryKeys
	}

	clauses, ok := splitExposureClauses(query)
	if !ok {
		return false, "连接词只允许 && 或 ||"
	}
	if len(clauses) == 0 {
		return false, "没有可识别的检索子句"
	}
	if len(clauses) > exposureMaxClauseLen {
		return false, fmt.Sprintf("子句超过 %d 个上限", exposureMaxClauseLen)
	}
	for _, clause := range clauses {
		if clause == "" {
			return false, "存在空的检索子句"
		}
		m := exposureClausePattern.FindStringSubmatch(clause)
		if m == nil {
			return false, fmt.Sprintf("子句 %q 不符合 字段=\"取值\" 文法", clause)
		}
		key, value := m[1], m[2]
		if !keys[key] {
			return false, fmt.Sprintf("引擎 %s 不支持检索字段 %q", engine, key)
		}
		if value == "" {
			return false, fmt.Sprintf("字段 %q 取值为空", key)
		}
		if len([]rune(value)) > exposureMaxValueLen {
			return false, fmt.Sprintf("字段 %q 取值超过 %d 字符上限", key, exposureMaxValueLen)
		}
	}
	return true, ""
}

// exposureConnectorPattern 匹配合法连接词（&& / ||，含两侧空白）。
var exposureConnectorPattern = regexp.MustCompile(`\s*(&&|\|\|)\s*`)

// splitExposureClauses 按 && / || 拆子句（本生成器不产出括号分组，校验器同样
// 不放行）。连接词混连允许（FOFA/鹰图均接受），但出现裸 & / | 等非法连接时
// 返回 ok=false——整条语句按不通过处理，不做局部猜测。
func splitExposureClauses(query string) ([]string, bool) {
	parts := exposureConnectorPattern.Split(query, -1)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil, false // 空段：首尾或连续连接词，句式不完整
		}
		out = append(out, p)
	}
	return out, true
}

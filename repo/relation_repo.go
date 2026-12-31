package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// 关系图谱（G5）。表在 schema_governance 里已建好，这里补读写。
//
// 边类型（与 relations_type_chk 对齐）：
//   same_ip        同 IP
//   same_icon      同图标 sha256
//   same_fp        同技术栈（每个 tech 一条关系；组内站点超过 maxRelationFPGroup 时
//                  视为通用技术栈过连，不建边）
//   same_cert      同证书 sha256
//   same_cert_org  同证书组织（Subject O；跨根域的企业归属强信号）
//   same_c_segment 同 /24 网段
//   redirect       A 的落地页是 B
//   domain_parent  父域 → 子域（同一项目内）
//   api_ref        站点 A 的 JS/指纹引用了项目内站点 B（api_hosts，跨站资产归属）
//   env_sibling    测试/预发/灰度等环境域名与其同名正式域名（test-api → api）
//   same_body      同响应体 hash（同模板/默认页；大组视为通用错误页不建边）
//   same_cookie    同 cookie 名集合（同后端框架/网关；大组不建边）
//   same_js        同 JS 框架集合（同前端技术栈；大组不建边）
//   same_icp_owner 同 ICP 备案主办单位（跨根域的企业归属，来自 icp_filings.unit_name）
//   same_person    同 ICP 备案负责人（人员同源：同一负责人备案的站点，来自 icp_filings.leader_name）
//
// cname 仍无直接数据来源，不生成。
//
// 证据口径：每条边必须挂两侧站点各自的原始记录；没有 raw_record 的站点
// 不参与建边（无证据不出边）。

const maxRelationGroup = 200

type relationSite struct {
	ID           int64
	ProjectID    int64
	Host         string
	IP           string
	IconSHA256   string
	CertSHA256   string
	CertOrg      string
	FinalHost    string
	Tech         []string
	APIHosts     []string
	BodyHash     string
	CookieNames  []string
	JSFrameworks []string
	ICPUnit      string // ICP 主办单位（归一化后）
	ICPPerson    string // ICP 负责人（归一化后）
	RecordID     *int64
}

// icpOwner 单个备案域名的归属信息。
type icpOwner struct {
	Unit   string
	Person string
}

// 分组上限：通用的 same_ip / same_cert 等仍用 maxRelationGroup；
// 容易"过连"的弱特征（技术栈、body hash、cookie 集合、JS 框架集合）用更小的上限，
// 超过上限说明是 nginx/通用错误页这类通用特征，星形建边只会制造噪声。
const maxRelationFPGroup = 20

type relationPair struct {
	Type       string
	Key        string
	Left       relationSite
	Right      relationSite
	Confidence float64
}

type RelationNode struct {
	ID         int64  `json:"id"`
	ProjectID  int64  `json:"project_id"`
	Host       string `json:"host"`
	Value      string `json:"value"`
	Title      string `json:"title"`
	IP         string `json:"ip"`
	IconSHA256 string `json:"icon_sha256"`
}

type RelationEdge struct {
	ID         int64        `json:"id"`
	Type       string       `json:"type"`
	Key        string       `json:"key"`
	Confidence float64      `json:"confidence"`
	Left       RelationNode `json:"left"`
	Right      RelationNode `json:"right"`
}

// RelationEvidenceRow 单条关系边的证据行（relation_evidence → raw_records）。
// side 标明证据记录属于边的哪一侧站点，图谱证据抽屉按侧分组展示。
type RelationEvidenceRow struct {
	RecordID   int64      `json:"record_id"`
	Source     string     `json:"source"`
	Value      string     `json:"value"`
	Note       string     `json:"note"`
	ObservedAt *time.Time `json:"observed_at"`
	Side       string     `json:"side"`
	Host       string     `json:"host"`
}

type RelationGraph struct {
	Nodes      []RelationNode `json:"nodes"`
	Edges      []RelationEdge `json:"edges"`
	TotalEdges int64          `json:"total_edges"`
	Truncated  bool           `json:"truncated"`
}

type RelationIndexStatus struct {
	ByType   map[string]int64 `json:"by_type"`
	Edges    int64            `json:"edges"`
	Evidence int64            `json:"evidence"`
	Sites    int64            `json:"sites"`
}

type RelationRepo interface {
	// Rebuild 重建一个项目（projectID=0 表示全部项目）的关系边与证据。
	Rebuild(ctx context.Context, projectID int64) (map[string]int64, error)
	List(ctx context.Context, projectID int64, typ string, limit int) (*RelationGraph, error)
	Status(ctx context.Context, projectID int64) (*RelationIndexStatus, error)
	// EdgeEvidence 一条边的全部证据行（按观测时间倒序）。
	EdgeEvidence(ctx context.Context, relationID int64) ([]RelationEvidenceRow, error)
}

type relationRepo struct{ r *Repo }

func (r *Repo) Relations() RelationRepo { return &relationRepo{r: r} }

func (r *relationRepo) Rebuild(ctx context.Context, projectID int64) (map[string]int64, error) {
	rows, err := r.r.pool.Query(ctx, `
SELECT s.id, s.project_id, lower(s.host), coalesce(s.ip::text, ''), coalesce(s.icon_sha256, ''),
       coalesce(s.cert_sha256, ''), coalesce(s.cert_org, ''), coalesce(s.final_host, ''),
       s.tech, s.api_hosts, coalesce(s.body_hash, ''), coalesce(s.cookie_names, '[]'::jsonb),
       coalesce(s.js_frameworks, '[]'::jsonb),
       (SELECT rr.id FROM raw_records rr WHERE rr.site_id = s.id ORDER BY rr.observed_at DESC LIMIT 1)
  FROM sites s
 WHERE ($1 = 0 OR s.project_id = $1)`, projectID)
	if err != nil {
		return nil, err
	}
	sites := make([]relationSite, 0, 256)
	for rows.Next() {
		var s relationSite
		var tech, apiHosts, cookieNames, jsFrameworks []byte
		if err := rows.Scan(&s.ID, &s.ProjectID, &s.Host, &s.IP, &s.IconSHA256,
			&s.CertSHA256, &s.CertOrg, &s.FinalHost, &tech, &apiHosts, &s.BodyHash,
			&cookieNames, &jsFrameworks, &s.RecordID); err != nil {
			rows.Close()
			return nil, err
		}
		if len(tech) > 0 {
			_ = json.Unmarshal(tech, &s.Tech)
		}
		if len(apiHosts) > 0 {
			_ = json.Unmarshal(apiHosts, &s.APIHosts)
		}
		if len(cookieNames) > 0 {
			_ = json.Unmarshal(cookieNames, &s.CookieNames)
		}
		if len(jsFrameworks) > 0 {
			_ = json.Unmarshal(jsFrameworks, &s.JSFrameworks)
		}
		sites = append(sites, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	icpOwners, err := r.loadICPOwners(ctx, projectID)
	if err != nil {
		return nil, err
	}
	if len(icpOwners) > 0 {
		applyICPOwners(sites, icpOwners)
	}

	pairs := buildRelationPairs(sites)

	tx, err := r.r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `DELETE FROM relations WHERE ($1 = 0 OR project_id = $1)`, projectID); err != nil {
		return nil, err
	}

	stats := map[string]int64{}
	for _, p := range pairs {
		var relationID int64
		err := tx.QueryRow(ctx, `
INSERT INTO relations (project_id, type, key, left_site_id, right_site_id, confidence)
VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT (project_id, type, key, left_site_id, right_site_id) DO NOTHING
RETURNING id`,
			p.Left.ProjectID, p.Type, p.Key, p.Left.ID, p.Right.ID, p.Confidence).Scan(&relationID)
		if err != nil {
			if isNoRows(err) {
				continue
			}
			return nil, fmt.Errorf("写入关系失败: %w", err)
		}
		stats[p.Type]++
		for _, s := range []relationSite{p.Left, p.Right} {
			if s.RecordID == nil {
				continue
			}
			if _, err := tx.Exec(ctx, `
INSERT INTO relation_evidence (relation_id, record_id, note)
VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, relationID, *s.RecordID, p.Type+" evidence"); err != nil {
				return nil, fmt.Errorf("写入关系证据失败: %w", err)
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return stats, nil
}

// loadICPOwners 读取项目内的 ICP 备案快照，按域名整理主办单位与负责人。
// 同一个域名可能出现在多次查询快照里：后查到的非空字段覆盖旧值，空值不覆盖。
func (r *relationRepo) loadICPOwners(ctx context.Context, projectID int64) (map[string]icpOwner, error) {
	rows, err := r.r.pool.Query(ctx, `
SELECT lower(btrim(domain)), lower(btrim(unit_name)), lower(btrim(leader_name))
  FROM icp_filings
 WHERE ($1 = 0 OR project_id = $1) AND btrim(domain) <> ''`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]icpOwner{}
	for rows.Next() {
		var domain, unit, person string
		if err := rows.Scan(&domain, &unit, &person); err != nil {
			return nil, err
		}
		domain = normalizeICPOwnerDomain(domain)
		if domain == "" {
			continue
		}
		cur := out[domain]
		if u := normalizeICPUnit(unit); u != "" {
			cur.Unit = u
		}
		if p := normalizePersonName(person); p != "" {
			cur.Person = p
		}
		if cur.Unit != "" || cur.Person != "" {
			out[domain] = cur
		}
	}
	return out, rows.Err()
}

func normalizeICPUnit(unit string) string {
	u := normalizeOrg(unit)
	switch u {
	case "", "-", "—", "--", "无", "暂无", "未知", "不详", "none", "null", "n/a", "na":
		return ""
	}
	return u
}

func normalizeICPOwnerDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimPrefix(d, "www.")
	d = strings.TrimSuffix(d, ".")
	return d
}

// normalizePersonName 归一化负责人姓名；占位符与单字姓名（误抽）不参与人员同源。
func normalizePersonName(name string) string {
	n := strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(name)), " "))
	switch n {
	case "", "-", "—", "--", "无", "暂无", "未知", "不详", "none", "null", "n/a", "na":
		return ""
	}
	if len([]rune(n)) < 2 {
		return ""
	}
	return n
}

// applyICPOwners 把 ICP 备案归属按最长后缀匹配到站点 host 上。
// 例：备案 domain=example.com 可匹配 api.example.com；同时存在 a.example.com 的备案时优先更长的。
func applyICPOwners(sites []relationSite, owners map[string]icpOwner) {
	for i := range sites {
		host := normalizeICPOwnerDomain(sites[i].Host)
		for host != "" {
			if owner, ok := owners[host]; ok {
				sites[i].ICPUnit = owner.Unit
				sites[i].ICPPerson = owner.Person
				break
			}
			idx := strings.Index(host, ".")
			if idx < 0 {
				break
			}
			host = host[idx+1:]
		}
	}
}

func isNoRows(err error) bool { return errors.Is(err, pgx.ErrNoRows) }

// buildRelationPairs 是纯函数：给定站点快照产出关系边。
// 每个分组用「第一个站点 ↔ 其余站点」的星形边，避免组内笛卡尔积。
func buildRelationPairs(sites []relationSite) []relationPair {
	out := make([]relationPair, 0)
	seen := map[string]bool{}
	addCapped := func(typ, key string, group []relationSite, confidence float64, maxGroup int) {
		if len(group) < 2 {
			return
		}
		sort.Slice(group, func(i, j int) bool { return group[i].ID < group[j].ID })
		if len(group) > maxGroup {
			if maxGroup != maxRelationGroup {
				return
			}
			group = group[:maxRelationGroup]
		}
		hub := group[0]
		for i := 1; i < len(group); i++ {
			left, right := hub, group[i]
			if left.ID > right.ID {
				left, right = right, left
			}
			if left.RecordID == nil || right.RecordID == nil {
				continue
			}
			id := fmt.Sprintf("%s\x00%s\x00%d\x00%d", typ, key, left.ID, right.ID)
			if seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, relationPair{Type: typ, Key: key, Left: left, Right: right, Confidence: confidence})
		}
	}
	add := func(typ, key string, group []relationSite, confidence float64) {
		addCapped(typ, key, group, confidence, maxRelationGroup)
	}

	byIP := map[string][]relationSite{}
	byIcon := map[string][]relationSite{}
	byTech := map[string][]relationSite{}
	byCert := map[string][]relationSite{}
	byCSeg := map[string][]relationSite{}
	byCertOrg := map[string][]relationSite{}
	byBody := map[string][]relationSite{}
	byCookie := map[string][]relationSite{}
	byJS := map[string][]relationSite{}
	byICPUnit := map[string][]relationSite{}
	byPerson := map[string][]relationSite{}
	byHost := map[int64]map[string]relationSite{}

	for _, s := range sites {
		if s.IP != "" {
			k := fmt.Sprintf("%d|%s", s.ProjectID, s.IP)
			byIP[k] = append(byIP[k], s)
			// C 段：同一 /24 内不同 IP 视为相邻资产（内网横向的常见跳板路径）。
			if seg := cSegment(s.IP); seg != "" {
				k := fmt.Sprintf("%d|%s", s.ProjectID, seg)
				byCSeg[k] = append(byCSeg[k], s)
			}
		}
		if s.IconSHA256 != "" {
			k := fmt.Sprintf("%d|%s", s.ProjectID, s.IconSHA256)
			byIcon[k] = append(byIcon[k], s)
		}
		if s.CertSHA256 != "" {
			k := fmt.Sprintf("%d|%s", s.ProjectID, s.CertSHA256)
			byCert[k] = append(byCert[k], s)
		}
		if org := normalizeOrg(s.CertOrg); org != "" {
			k := fmt.Sprintf("%d|%s", s.ProjectID, org)
			byCertOrg[k] = append(byCertOrg[k], s)
		}
		for _, t := range s.Tech {
			t = strings.ToLower(strings.TrimSpace(t))
			if t == "" {
				continue
			}
			k := fmt.Sprintf("%d|%s", s.ProjectID, t)
			byTech[k] = append(byTech[k], s)
		}
		if bh := strings.ToLower(strings.TrimSpace(s.BodyHash)); bh != "" {
			k := fmt.Sprintf("%d|%s", s.ProjectID, bh)
			byBody[k] = append(byBody[k], s)
		}
		if sig := normalizedNameSet(s.CookieNames); sig != "" {
			k := fmt.Sprintf("%d|%s", s.ProjectID, sig)
			byCookie[k] = append(byCookie[k], s)
		}
		if sig := normalizedNameSet(s.JSFrameworks); sig != "" {
			k := fmt.Sprintf("%d|%s", s.ProjectID, sig)
			byJS[k] = append(byJS[k], s)
		}
		if unit := normalizeICPUnit(s.ICPUnit); unit != "" {
			k := fmt.Sprintf("%d|%s", s.ProjectID, unit)
			byICPUnit[k] = append(byICPUnit[k], s)
		}
		if person := normalizePersonName(s.ICPPerson); person != "" {
			k := fmt.Sprintf("%d|%s", s.ProjectID, person)
			byPerson[k] = append(byPerson[k], s)
		}
		if byHost[s.ProjectID] == nil {
			byHost[s.ProjectID] = map[string]relationSite{}
		}
		byHost[s.ProjectID][s.Host] = s
	}

	for k, g := range byIP {
		add("same_ip", strings.SplitN(k, "|", 2)[1], g, 0.9)
	}
	for k, g := range byCert {
		add("same_cert", strings.SplitN(k, "|", 2)[1], g, 0.95)
	}
	for k, g := range byCSeg {
		add("same_c_segment", strings.SplitN(k, "|", 2)[1], g, 0.5)
	}
	for k, g := range byIcon {
		add("same_icon", strings.SplitN(k, "|", 2)[1], g, 0.8)
	}
	for k, g := range byTech {
		addCapped("same_fp", strings.SplitN(k, "|", 2)[1], g, 0.6, maxRelationFPGroup)
	}
	for k, g := range byCertOrg {
		add("same_cert_org", strings.SplitN(k, "|", 2)[1], g, 0.85)
	}
	for k, g := range byBody {
		addCapped("same_body", strings.SplitN(k, "|", 2)[1], g, 0.55, maxRelationFPGroup)
	}
	for k, g := range byCookie {
		addCapped("same_cookie", strings.SplitN(k, "|", 2)[1], g, 0.6, maxRelationFPGroup)
	}
	for k, g := range byJS {
		addCapped("same_js", strings.SplitN(k, "|", 2)[1], g, 0.55, maxRelationFPGroup)
	}
	for k, g := range byICPUnit {
		add("same_icp_owner", strings.SplitN(k, "|", 2)[1], g, 0.8)
	}
	for k, g := range byPerson {
		addCapped("same_person", strings.SplitN(k, "|", 2)[1], g, 0.85, maxRelationFPGroup)
	}

	// redirect：A 的落地页是 B 的 host。每个源站各自成边（多个源跳同一目标时
	// 不能只保留最后一条），只连项目内已存在的站点。
	for _, s := range sites {
		if s.FinalHost == "" || s.FinalHost == s.Host {
			continue
		}
		if dst, ok := byHost[s.ProjectID][s.FinalHost]; ok && dst.ID != s.ID {
			add("redirect", s.FinalHost, []relationSite{s, dst}, 0.7)
		}
	}

	// api_ref：A 的 JS/指纹里引用了项目内站点 B 的 host（跨站 API 归属线索）。
	for _, s := range sites {
		for _, raw := range s.APIHosts {
			h := strings.TrimSpace(strings.ToLower(raw))
			if h == "" || h == s.Host {
				continue
			}
			if dst, ok := byHost[s.ProjectID][h]; ok && dst.ID != s.ID {
				add("api_ref", h, []relationSite{s, dst}, 0.75)
			}
		}
	}

	// env_sibling：测试/预发/灰度域名的"去环境标记"同名正式站点。
	// 只在正式站点也存在于项目内时建边，不跨项目、不向外猜域。
	for _, s := range sites {
		sib := envHostSibling(s.Host)
		if sib == "" || sib == s.Host {
			continue
		}
		if dst, ok := byHost[s.ProjectID][sib]; ok && dst.ID != s.ID {
			add("env_sibling", sib, []relationSite{s, dst}, 0.65)
		}
	}

	// 父域 → 子域：只连项目内「已存在的直接祖先」。
	for _, hosts := range byHost {
		for host, child := range hosts {
			parent := host
			for {
				idx := strings.Index(parent, ".")
				if idx < 0 {
					break
				}
				parent = parent[idx+1:]
				if parentSite, ok := hosts[parent]; ok && parentSite.ID != child.ID {
					add("domain_parent", parent, []relationSite{parentSite, child}, 1.0)
					break
				}
			}
		}
	}
	return out
}

// normalizeOrg 归一化证书组织名，用于同组织建边。
func normalizeOrg(org string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(org)), " "))
}

// normalizedNameSet 返回排序、去空白、小写化后的名字集合签名。
func normalizedNameSet(names []string) string {
	if len(names) == 0 {
		return ""
	}
	seen := make(map[string]struct{}, len(names))
	out := make([]string, 0, len(names))
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" {
			continue
		}
		if _, dup := seen[n]; dup {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// relationEnvMarkers 与 wih 的环境域名标记保持一致（避免 repo 依赖 recon 包）。
var relationEnvMarkers = map[string]struct{}{
	"test": {}, "dev": {}, "staging": {}, "stage": {}, "uat": {}, "pre": {},
	"preprod": {}, "gray": {}, "grey": {}, "sit": {}, "beta": {}, "qa": {},
	"demo": {}, "internal": {}, "sandbox": {}, "mock": {},
}

func envMarkerToken(tok string) bool {
	if _, ok := relationEnvMarkers[tok]; ok {
		return true
	}
	for marker := range relationEnvMarkers {
		if strings.HasPrefix(tok, marker) && len(tok) > len(marker) {
			rest := tok[len(marker):]
			allDigit := true
			for _, r := range rest {
				if r < '0' || r > '9' {
					allDigit = false
					break
				}
			}
			if allDigit {
				return true
			}
		}
	}
	return false
}

// envHostSibling 去掉 host 标签里的环境标记词，得到同名正式域名。
// 例：test-api.example.com → api.example.com；api-uat.example.com → api.example.com；
// test.example.com → example.com。没有环境标记时返回空串。
func envHostSibling(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return ""
	}
	labels := strings.Split(host, ".")
	changed := false
	out := make([]string, 0, len(labels))
	for _, label := range labels {
		parts := strings.FieldsFunc(label, func(r rune) bool { return r == '-' || r == '_' })
		if len(parts) <= 1 {
			if envMarkerToken(label) {
				changed = true
				continue
			}
			out = append(out, label)
			continue
		}
		kept := make([]string, 0, len(parts))
		for _, p := range parts {
			if envMarkerToken(p) {
				changed = true
				continue
			}
			kept = append(kept, p)
		}
		if len(kept) == 0 {
			continue // 整个标签就是环境词（如 test.example.com），去掉该标签
		}
		out = append(out, strings.Join(kept, "-"))
	}
	if !changed || len(out) < 2 {
		return ""
	}
	return strings.Join(out, ".")
}

func (r *relationRepo) List(ctx context.Context, projectID int64, typ string, limit int) (*RelationGraph, error) {
	if limit <= 0 {
		limit = 500
	}
	if limit > 5000 {
		limit = 5000
	}
	rows, err := r.r.pool.Query(ctx, `
SELECT r.id, r.type, r.key, r.confidence,
       l.id, l.project_id, l.host, coalesce(l.value, ''), coalesce(l.title, ''), coalesce(l.ip::text, ''), coalesce(l.icon_sha256, ''),
       rr.id, rr.project_id, rr.host, coalesce(rr.value, ''), coalesce(rr.title, ''), coalesce(rr.ip::text, ''), coalesce(rr.icon_sha256, '')
  FROM relations r
  JOIN sites l  ON l.id = r.left_site_id
  JOIN sites rr ON rr.id = r.right_site_id
 WHERE ($1 = 0 OR r.project_id = $1) AND ($2 = '' OR r.type = $2)
 ORDER BY r.id
 LIMIT $3`, projectID, typ, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	graph := &RelationGraph{Nodes: []RelationNode{}, Edges: []RelationEdge{}}
	if err := r.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM relations WHERE ($1 = 0 OR project_id = $1) AND ($2 = '' OR type = $2)`,
		projectID, typ).Scan(&graph.TotalEdges); err != nil {
		return nil, err
	}
	nodeSeen := map[int64]bool{}
	for rows.Next() {
		var e RelationEdge
		var l, rr RelationNode
		if err := rows.Scan(&e.ID, &e.Type, &e.Key, &e.Confidence,
			&l.ID, &l.ProjectID, &l.Host, &l.Value, &l.Title, &l.IP, &l.IconSHA256,
			&rr.ID, &rr.ProjectID, &rr.Host, &rr.Value, &rr.Title, &rr.IP, &rr.IconSHA256); err != nil {
			return nil, err
		}
		if len(graph.Edges) >= limit {
			graph.Truncated = true
			break
		}
		e.Left, e.Right = l, rr
		graph.Edges = append(graph.Edges, e)
		for _, n := range []RelationNode{l, rr} {
			if !nodeSeen[n.ID] {
				nodeSeen[n.ID] = true
				graph.Nodes = append(graph.Nodes, n)
			}
		}
	}
	return graph, rows.Err()
}

func (r *relationRepo) Status(ctx context.Context, projectID int64) (*RelationIndexStatus, error) {
	out := &RelationIndexStatus{ByType: map[string]int64{}}
	rows, err := r.r.pool.Query(ctx,
		`SELECT type, count(*) FROM relations WHERE ($1 = 0 OR project_id = $1) GROUP BY 1 ORDER BY 2 DESC`,
		projectID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var typ string
		var n int64
		if err := rows.Scan(&typ, &n); err != nil {
			rows.Close()
			return nil, err
		}
		out.ByType[typ] = n
		out.Edges += n
	}
	rows.Close()

	if err := r.r.pool.QueryRow(ctx, `
SELECT (SELECT count(*) FROM relation_evidence e JOIN relations r ON r.id = e.relation_id
         WHERE ($1 = 0 OR r.project_id = $1)),
       (SELECT count(*) FROM sites WHERE ($1 = 0 OR project_id = $1))`, projectID).
		Scan(&out.Evidence, &out.Sites); err != nil {
		return nil, err
	}
	return out, nil
}

// EdgeEvidence 取一条关系边的全部证据行：relation_evidence → raw_records → sites，
// side 标明每行证据记录属于边的哪一侧。证据行在重建时保证 record_id 非空，
// 这里用 JOIN 直连；脏数据（记录被清理）会连带 evidence 行一起被 retention 清掉。
func (r *relationRepo) EdgeEvidence(ctx context.Context, relationID int64) ([]RelationEvidenceRow, error) {
	rows, err := r.r.pool.Query(ctx, `
SELECT e.record_id, coalesce(rr.source, ''), coalesce(rr.value, ''), coalesce(e.note, ''), rr.observed_at,
       CASE WHEN rr.site_id = r.left_site_id THEN 'left' ELSE 'right' END,
       coalesce(s.host, '')
  FROM relation_evidence e
  JOIN relations r ON r.id = e.relation_id
  JOIN raw_records rr ON rr.id = e.record_id
  LEFT JOIN sites s ON s.id = rr.site_id
 WHERE e.relation_id = $1
 ORDER BY rr.observed_at DESC, e.record_id DESC`, relationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []RelationEvidenceRow{}
	for rows.Next() {
		var ev RelationEvidenceRow
		if err := rows.Scan(&ev.RecordID, &ev.Source, &ev.Value, &ev.Note, &ev.ObservedAt,
			&ev.Side, &ev.Host); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// cSegment 取 IPv4 的 /24 前缀（"10.0.1." 这种形式，前三位点号结尾）。
// IPv6 没有 C 段概念，直接返回空串，不参与建边。
func cSegment(ip string) string {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return ""
	}
	for _, p := range parts {
		if p == "" {
			return ""
		}
	}
	return parts[0] + "." + parts[1] + "." + parts[2] + "."
}

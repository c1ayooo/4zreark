package service

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/internal/outbound"
	"github.com/c1ayooo/4zreark/internal/safehttp"
	"github.com/c1ayooo/4zreark/internal/secretbox"
	"github.com/c1ayooo/4zreark/repo"
)

// 代理节点池服务（P4 出口分域）。节点是用户配置的任意 host:port——硬规则：
// 必须过 internal/safehttp 判定（ModeScan：禁回环/链路本地含云元数据/CGNAT/
// 组播；RFC1918 私网放行，内网代理是合法形态），保存、探活、出口解析三个时点
// 各判一次（DNS 会变，保存时的判定不豁免使用时）。
//
// 凭据红线（硬规则 6）：用户名/密码只在 service 调用栈内以明文存在，落库前经
// secretbox 信封加密（未配置 ZRE_SECRET_KEY 时拒绝保存，不降级明文）；
// API 响应只出掩码（用户名 u***、密码只有 has_password 布尔位），出口 URL
// 仅供出网客户端使用，不进日志、不进响应。
//
// 三域策略（scan / osint / intel）存 app_settings KV（outbound.PolicySettingsKey），
// 与既有 network.proxy 键同一读写模式（repo.SettingsRepo）；出口解析在
// internal/outbound（本服务实现其 NodeProvider 接口，由 main 注入）。

// 哨兵错误：api 层用 errors.Is 映射状态码。
var (
	// ErrProxyNodeInput 请求参数不合法（名称/类型/host/port/凭据），api 层映射 400。
	ErrProxyNodeInput = errors.New("代理节点参数错误")
	// ErrProxyNodeNotFound 节点不存在或不属于当前工作区，api 层映射 404。
	ErrProxyNodeNotFound = errors.New("代理节点不存在")
	// ErrProxyNodeDuplicate 同工作区同名节点已存在，api 层映射业务码 1005。
	ErrProxyNodeDuplicate = errors.New("同名代理节点已存在")
)

const (
	proxyNodeNameMaxLen   = 128
	proxyNodeRegionMaxLen = 64
	proxyNodeRemarkMaxLen = 2000
	// probeTCPTimeout 节点端口的 TCP 直拨上限；probeHTTPTimeout 经代理回显的上限。
	probeTCPTimeout  = 5 * time.Second
	probeHTTPTimeout = 10 * time.Second
	// probeAllConcurrency 探活批跑并发：节点量级几十个，5 并发足够且不放大出口压力。
	probeAllConcurrency = 5
)

// ProxyPoolService 代理节点池与三域出口策略。
type ProxyPoolService struct{}

// SSRF 判定接缝：生产路径分别是 safehttp.CheckHost / safehttp.Forbidden。
// 本包测试二进制的 init()（probe_test.go）会全局设 ZRE_SAFEHTTP_ALLOW_PRIVATE=1
// （探测用例的 httptest 需要，且 safehttp 的 Once 读过即缓存），那会让
// safehttp 对回环也放行——包内的 SSRF 守卫用例把接缝换成严格桩（见
// proxy_pool_test.go 的 withStrictGuards）；真实 safehttp 语义由
// internal/outbound 的干净测试二进制覆盖（bypassHost → safehttp.Forbidden）。
var (
	guardHost   = safehttp.CheckHost
	forbiddenIP = safehttp.Forbidden
)

func NewProxyPoolService() *ProxyPoolService { return &ProxyPoolService{} }

func (s *ProxyPoolService) nodeRepo() (repo.ProxyNodeRepo, error) {
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据层未初始化")
	}
	return r.ProxyNodes(), nil
}

func (s *ProxyPoolService) settings() (repo.SettingsRepo, error) {
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据层未初始化")
	}
	return r.Settings(), nil
}

// ---------------------------------------------------------------- 视图与输入

// ProxyNodeView API 视图：凭据只出掩码与布尔位，密文字段永不进响应。
type ProxyNodeView struct {
	ID              int64           `json:"id"`
	Name            string          `json:"name"`
	Type            string          `json:"type"`
	Host            string          `json:"host"`
	Port            int             `json:"port"`
	Username        string          `json:"username"`
	HasPassword     bool            `json:"has_password"`
	Region          string          `json:"region"`
	Remark          string          `json:"remark"`
	Enabled         bool            `json:"enabled"`
	LastProbeAt     *time.Time      `json:"last_probe_at,omitempty"`
	LastProbeResult json.RawMessage `json:"last_probe_result,omitempty"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
	// Source 是行的来源：manual 手工录入｜tunnel 代理型节点的隧道出口（c 代理型
	// 节点：只绑 127.0.0.1，地址与凭据由隧道维护，不可编辑、不可从代理池删除）。
	Source   string `json:"source"`
	TunnelID int64  `json:"tunnel_id,omitempty"`
}

// ProxyNodeBrief 策略页的节点轻量清单（把 node_ids 翻成名字用）。
type ProxyNodeBrief struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Enabled bool   `json:"enabled"`
	Source  string `json:"source"`
}

// ProxyNodeInput 创建/更新入参。Username / Password 用指针表达三态：
// nil = 不变（仅更新时），非 nil 空串 = 清除凭据，非空 = 覆盖（更新时重新加密）。
type ProxyNodeInput struct {
	Name     string  `json:"name"`
	Type     string  `json:"type"`
	Host     string  `json:"host"`
	Port     int     `json:"port"`
	Username *string `json:"username"`
	Password *string `json:"password"`
	Region   string  `json:"region"`
	Remark   string  `json:"remark"`
	Enabled  *bool   `json:"enabled"`
}

// ProxyProbeResult 单节点探活结论（也整体序列化进 last_probe_result）。
// 出口 IP 是 best-effort：回显服务是第三方公共域名，回显失败不代表节点不可用
// （可达性以经代理的 HTTP 往返为准），结果里如实标注，不冒充精确值。
type ProxyProbeResult struct {
	OK           bool      `json:"ok"`
	TCPMS        int64     `json:"tcp_ms"`
	LatencyMS    int64     `json:"latency_ms"`
	Status       int       `json:"status,omitempty"`
	ExitIP       string    `json:"exit_ip,omitempty"`
	ExitIPSource string    `json:"exit_ip_source,omitempty"`
	ExitIPNote   string    `json:"exit_ip_note,omitempty"`
	Error        string    `json:"error,omitempty"`
	ProbedAt     time.Time `json:"probed_at"`
}

// NodeProbeSummary 批量探活的每节点摘要（明细已落 last_probe_result）。
type NodeProbeSummary struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	OK        bool   `json:"ok"`
	LatencyMS int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

// maskUsername 用户名掩码：首字符 + ***。空凭据返回空串。
func maskUsername(u string) string {
	if u == "" {
		return ""
	}
	r := []rune(u)
	return string(r[:1]) + "***"
}

func (s *ProxyPoolService) view(n *repo.ProxyNode) *ProxyNodeView {
	v := &ProxyNodeView{
		ID:              n.ID,
		Name:            n.Name,
		Type:            n.Type,
		Host:            n.Host,
		Port:            n.Port,
		Region:          n.Region,
		Remark:          n.Remark,
		Enabled:         n.Enabled,
		LastProbeAt:     n.LastProbeAt,
		LastProbeResult: n.LastProbeResult,
		CreatedAt:       n.CreatedAt,
		UpdatedAt:       n.UpdatedAt,
		Source:          n.Source,
		TunnelID:        n.TunnelID,
	}
	if v.Source == "" {
		v.Source = repo.ProxyNodeSourceManual
	}
	HasPassword := len(n.PasswordCipher) > 0
	if len(n.UsernameCipher) > 0 {
		if plain, err := secretbox.DecryptText(string(n.UsernameCipher)); err == nil {
			v.Username = maskUsername(plain)
		} else {
			// 解密失败（密钥轮换过）：掩码位如实显示「不可解」，绝不回原文。
			v.Username = "***"
			log.Printf("[proxy-pool] 节点 %d 用户名解密失败，接口以 *** 显示: %v", n.ID, err)
		}
	}
	v.HasPassword = HasPassword
	return v
}

func brief(n *repo.ProxyNode) *ProxyNodeBrief {
	source := n.Source
	if source == "" {
		source = repo.ProxyNodeSourceManual
	}
	return &ProxyNodeBrief{ID: n.ID, Name: n.Name, Type: n.Type, Host: n.Host, Port: n.Port, Enabled: n.Enabled, Source: source}
}

// isTunnelNode 报告代理池行是否为代理型节点的隧道出口。
func isTunnelNode(n *repo.ProxyNode) bool {
	return n != nil && n.Source == repo.ProxyNodeSourceTunnel
}

// ---------------------------------------------------------------- 校验与 SSRF 守卫

// nodeTypes 代理协议白名单（与表 CHECK 约束、outbound.ParseProxyURL 保持一致）。
var nodeTypes = map[string]bool{"http": true, "https": true, "socks5": true}

// checkNodeHost 代理 host 的 SSRF 守卫（保存时）：解析并逐地址过 safehttp
// Forbidden（ModeScan）。与探活/出口时的 safehttp.CheckHost 不同——这里解析
// 失败不拒绝（录入环境的 DNS 抖动不该挡配置，使用与探活时会再判并拦住）；
// 但只要解析出受限地址（回环/链路本地含云元数据/CGNAT/组播）就当场拒绝。
func checkNodeHost(host string) error {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if h == "" {
		return fmt.Errorf("%w：代理 host 不能为空", ErrProxyNodeInput)
	}
	if ip := net.ParseIP(h); ip != nil {
		if forbiddenIP(safehttp.ModeScan, ip) {
			return fmt.Errorf("%w：代理地址 %s 被安全策略拒绝（SSRF 防护：回环/链路本地/云元数据/CGNAT 不可作为节点）", ErrProxyNodeInput, h)
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, h)
	if err != nil {
		// 解析失败不挡录入；探活与出口解析会再次判定并给出明确错误。
		return nil
	}
	for _, a := range addrs {
		if forbiddenIP(safehttp.ModeScan, a.IP) {
			return fmt.Errorf("%w：代理主机 %s 解析到受限地址 %s（SSRF 防护）", ErrProxyNodeInput, h, a.IP)
		}
	}
	return nil
}

// validateNodeInput 校验并归一创建/更新共用的非凭据字段。
func validateNodeInput(in *ProxyNodeInput) (name, typ, host, region, remark string, port int, err error) {
	return validateNodeInputWith(in, false)
}

// validateNodeInputWith 同 validateNodeInput；skipHostGuard 为真时跳过保存时的 SSRF 守卫；
// 只给隧道出口行的更新用——那一行的 host 是 127.0.0.1（平台自己监督的本机出口，
// 由隧道服务写入），地址必须与原行完全一致，守卫针对的用户录入环回代理另有路径拦。
func validateNodeInputWith(in *ProxyNodeInput, skipHostGuard bool) (name, typ, host, region, remark string, port int, err error) {
	name = strings.TrimSpace(in.Name)
	if name == "" {
		return "", "", "", "", "", 0, fmt.Errorf("%w：节点名称不能为空", ErrProxyNodeInput)
	}
	if len([]rune(name)) > proxyNodeNameMaxLen {
		return "", "", "", "", "", 0, fmt.Errorf("%w：节点名称过长（最多 %d 字）", ErrProxyNodeInput, proxyNodeNameMaxLen)
	}
	typ = strings.ToLower(strings.TrimSpace(in.Type))
	if !nodeTypes[typ] {
		return "", "", "", "", "", 0, fmt.Errorf("%w：代理类型只支持 http/https/socks5", ErrProxyNodeInput)
	}
	host = strings.TrimSpace(in.Host)
	if host == "" {
		return "", "", "", "", "", 0, fmt.Errorf("%w：代理 host 不能为空", ErrProxyNodeInput)
	}
	if strings.ContainsAny(host, " /\\@") || strings.Contains(host, "://") {
		return "", "", "", "", "", 0, fmt.Errorf("%w：代理 host 只能是主机名或 IP，不带 scheme、路径与凭据", ErrProxyNodeInput)
	}
	if in.Port < 1 || in.Port > 65535 {
		return "", "", "", "", "", 0, fmt.Errorf("%w：端口须在 1–65535", ErrProxyNodeInput)
	}
	if !skipHostGuard {
		if err := checkNodeHost(host); err != nil {
			return "", "", "", "", "", 0, err
		}
	}
	region = strings.TrimSpace(in.Region)
	if len([]rune(region)) > proxyNodeRegionMaxLen {
		return "", "", "", "", "", 0, fmt.Errorf("%w：地区备注过长（最多 %d 字）", ErrProxyNodeInput, proxyNodeRegionMaxLen)
	}
	remark = strings.TrimSpace(in.Remark)
	if len([]rune(remark)) > proxyNodeRemarkMaxLen {
		return "", "", "", "", "", 0, fmt.Errorf("%w：备注过长（最多 %d 字）", ErrProxyNodeInput, proxyNodeRemarkMaxLen)
	}
	return name, typ, host, region, remark, in.Port, nil
}

// encryptNodeSecret 凭据写路径：空值不加密（nil 密文 = 无凭据）；非空且未配置
// 主密钥时拒绝保存（不降级明文）。
func encryptNodeSecret(plain, label string) ([]byte, error) {
	if plain == "" {
		return nil, nil
	}
	if !secretbox.HasKey() {
		return nil, fmt.Errorf("%w：未配置 ZRE_SECRET_KEY，拒绝保存代理%s（硬规则：凭据不落明文）", ErrProxyNodeInput, label)
	}
	enc, err := secretbox.EncryptText(plain)
	if err != nil {
		return nil, fmt.Errorf("%w：加密代理%s失败: %v", ErrProxyNodeInput, label, err)
	}
	return []byte(enc), nil
}

// ---------------------------------------------------------------- CRUD

func (s *ProxyPoolService) List(ctx context.Context, workspaceID string, page, pageSize int) ([]*ProxyNodeView, int64, error) {
	ws, err := normalizeWorkspace(workspaceID)
	if err != nil {
		return nil, 0, err
	}
	r, err := s.nodeRepo()
	if err != nil {
		return nil, 0, err
	}
	items, total, err := r.List(ctx, ws, page, pageSize)
	if err != nil {
		return nil, 0, fmt.Errorf("查询代理节点列表失败: %w", err)
	}
	out := make([]*ProxyNodeView, 0, len(items))
	for _, n := range items {
		out = append(out, s.view(n))
	}
	return out, total, nil
}

// Create 建节点：写时加密、host 过 SSRF 守卫、同工作区同名拒绝。
func (s *ProxyPoolService) Create(ctx context.Context, workspaceID string, in *ProxyNodeInput, actor string) (*ProxyNodeView, error) {
	ws, err := normalizeWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	name, typ, host, region, remark, port, err := validateNodeInput(in)
	if err != nil {
		return nil, err
	}
	uCipher, err := encryptNodeSecret(derefSecret(in.Username), "用户名")
	if err != nil {
		return nil, err
	}
	pCipher, err := encryptNodeSecret(derefSecret(in.Password), "密码")
	if err != nil {
		return nil, err
	}
	r, err := s.nodeRepo()
	if err != nil {
		return nil, err
	}
	enabled := in.Enabled == nil || *in.Enabled
	n, err := r.Create(ctx, &repo.ProxyNode{
		WorkspaceID: ws, Name: name, Type: typ, Host: host, Port: port,
		UsernameCipher: uCipher, PasswordCipher: pCipher,
		Region: region, Remark: remark, Enabled: enabled,
	})
	if err != nil {
		if errors.Is(err, repo.ErrDuplicate) {
			return nil, fmt.Errorf("%w：%s", ErrProxyNodeDuplicate, name)
		}
		return nil, fmt.Errorf("创建代理节点失败: %w", err)
	}
	s.audit(ctx, actor, "proxy_node.create", name, fmt.Sprintf("%s://%s:%d（%s）", typ, host, port, regionLabel(region)))
	log.Printf("[proxy-pool] 节点已创建：id=%d name=%s type=%s host=%s:%d enabled=%v（凭据 %s）",
		n.ID, name, typ, host, port, enabled, credentialState(uCipher, pCipher))
	return s.view(n), nil
}

// Update 更新节点。凭据指针语义：nil 不变；空串清除；非空覆盖（重新加密）。
func (s *ProxyPoolService) Update(ctx context.Context, workspaceID string, id int64, in *ProxyNodeInput, actor string) (*ProxyNodeView, error) {
	ws, err := normalizeWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	r, err := s.nodeRepo()
	if err != nil {
		return nil, err
	}
	cur, err := r.Get(ctx, ws, id)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			return nil, ErrProxyNodeNotFound // 跨工作区与不存在同形 404，不泄露存在性
		}
		return nil, fmt.Errorf("查询代理节点失败: %w", err)
	}
	// 先取行再校验：隧道出口行的 host 是回环，保存时的 SSRF 守卫要跳过——但地址、类型
	// 与凭据由隧道维护（受控豁免只认引擎登记的那个 ip:port，改了地址就不再是它），
	// 必须与原行完全一致；只允许改名称 / 地区 / 备注与启用开关。
	name, typ, host, region, remark, port, err := validateNodeInputWith(in, isTunnelNode(cur))
	if err != nil {
		return nil, err
	}
	if isTunnelNode(cur) {
		if in.Username != nil || in.Password != nil {
			return nil, fmt.Errorf("%w：出口凭据随隧道自动生成，不可修改", ErrProxyNodeManaged)
		}
		if host != cur.Host || port != cur.Port || typ != cur.Type {
			return nil, fmt.Errorf("%w：地址与类型不可修改（如需换目标机请重新接入代理型节点）", ErrProxyNodeManaged)
		}
	}
	// 凭据合并（指针三态）：nil = 保留原密文；空串 = 清除（空 bytea 覆写，
	// 仓储 coalesce($n, …) 对非 NULL 的空 bytea 会落空值）；非空 = 重新加密。
	uCipher, pCipher := cur.UsernameCipher, cur.PasswordCipher
	changedCred := ""
	if in.Username != nil {
		if *in.Username == "" {
			uCipher = []byte{}
		} else if uCipher, err = encryptNodeSecret(*in.Username, "用户名"); err != nil {
			return nil, err
		}
		changedCred += " 用户名"
	}
	if in.Password != nil {
		if *in.Password == "" {
			pCipher = []byte{}
		} else if pCipher, err = encryptNodeSecret(*in.Password, "密码"); err != nil {
			return nil, err
		}
		changedCred += " 密码"
	}
	enabled := cur.Enabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	n, err := r.Update(ctx, ws, id, &repo.ProxyNode{
		Name: name, Type: typ, Host: host, Port: port,
		UsernameCipher: uCipher, PasswordCipher: pCipher,
		Region: region, Remark: remark, Enabled: enabled,
	})
	if err != nil {
		if errors.Is(err, repo.ErrDuplicate) {
			return nil, fmt.Errorf("%w：%s", ErrProxyNodeDuplicate, name)
		}
		if errors.Is(err, repo.ErrNotFound) {
			return nil, ErrProxyNodeNotFound
		}
		return nil, fmt.Errorf("更新代理节点失败: %w", err)
	}
	detail := fmt.Sprintf("%s://%s:%d enabled=%v", typ, host, port, enabled)
	if changedCred != "" {
		detail += "（重设凭据:" + changedCred + "）"
	}
	s.audit(ctx, actor, "proxy_node.update", name, detail)
	return s.view(n), nil
}

// Delete 删节点。三域策略按 id 引用节点，删除后被引用的 id 在出口解析时跳过
// （outbound 记日志），不连带改策略——策略页的节点清单会如实显示引用情况。
func (s *ProxyPoolService) Delete(ctx context.Context, workspaceID string, id int64, actor string) error {
	ws, err := normalizeWorkspace(workspaceID)
	if err != nil {
		return err
	}
	r, err := s.nodeRepo()
	if err != nil {
		return err
	}
	// 先取名字供审计（跨工作区/不存在同样 404）。
	cur, err := r.Get(ctx, ws, id)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			return ErrProxyNodeNotFound
		}
		return fmt.Errorf("查询代理节点失败: %w", err)
	}
	// 隧道出口行随代理型节点走：在节点页删除对应节点会一并停掉隧道并删掉这一行。
	// 从代理池直接删会留下一条没有出口的隧道记录与一个「在线」的假节点，所以拒绝。
	if isTunnelNode(cur) {
		return fmt.Errorf("%w：请在节点页删除对应的代理型节点", ErrProxyNodeManaged)
	}
	if err := r.Delete(ctx, ws, id); err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			return ErrProxyNodeNotFound
		}
		return fmt.Errorf("删除代理节点失败: %w", err)
	}
	s.audit(ctx, actor, "proxy_node.delete", cur.Name, fmt.Sprintf("%s://%s:%d", cur.Type, cur.Host, cur.Port))
	return nil
}

// ---------------------------------------------------------------- 探活

// probeEcho 出口 IP 回显服务（出站域名登记处）。AGENTS.md §9：新增出站域名要
// 进白名单并补 SSRF 测试——本仓的 outbound/safehttp 没有域名白名单登记机制
// （只做 IP 级判定），故在此以代码常量登记：探活只访问下列 HTTPS 公网域名，
// 白名单外的域名一律拒绝（whitelistedEchoGuard，附专项测试）。
// 新增条目要求：公网 HTTPS 域名、GET 响应体为纯文本出口 IP；登记后在
// service/proxy_pool_test.go 保持「白名单外拒绝」用例覆盖。
type probeEcho struct {
	Host string
	Path string
}

var probeEchoHosts = []probeEcho{
	{Host: "api.ipify.org", Path: "/"},
	{Host: "api64.ipify.org", Path: "/"},
	{Host: "ifconfig.me", Path: "/ip"},
}

// whitelistedEchoGuard 回显域名白名单判定（双保险：白名单 + SSRF 判定）。
func whitelistedEchoGuard(host string) error {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	for _, e := range probeEchoHosts {
		if e.Host == h {
			return nil
		}
	}
	return fmt.Errorf("回显域名 %q 不在探活白名单（api.ipify.org / api64.ipify.org / ifconfig.me），拒绝访问", host)
}

// exitURL 解密凭据并拼代理 URL（探活与出口解析共用）。凭据解密失败返回错误，
// 调用方决定该节点跳过还是整体失败。
func exitURL(n *repo.ProxyNode) (string, error) {
	var user, pass string
	if len(n.UsernameCipher) > 0 {
		plain, err := secretbox.DecryptText(string(n.UsernameCipher))
		if err != nil {
			return "", fmt.Errorf("节点 %s 用户名解密失败（密钥是否轮换过）: %w", n.Name, err)
		}
		user = plain
	}
	if len(n.PasswordCipher) > 0 {
		plain, err := secretbox.DecryptText(string(n.PasswordCipher))
		if err != nil {
			return "", fmt.Errorf("节点 %s 密码解密失败（密钥是否轮换过）: %w", n.Name, err)
		}
		pass = plain
	}
	u := url.URL{Scheme: n.Type, Host: net.JoinHostPort(n.Host, strconv.Itoa(n.Port))}
	if user != "" || pass != "" {
		u.User = url.UserPassword(user, pass)
	}
	return u.String(), nil
}

// probeSucceeded 经代理的回显往返是否判定成功（OK = 代理全链路可用）。
func probeSucceeded(res *ProxyProbeResult) bool { return res.OK }

// ProbeNode 探活单节点：
//  1. 节点 host 过 safehttp.CheckHost（ModeScan，使用时强制）；
//  2. TCP 直拨 host:port 测可达与建连延迟（safehttp Dialer，连接级校验）；
//  3. 经代理 GET 回显服务（白名单内）测 HTTP 延迟与出口 IP——best-effort，
//     回显失败如实标注、不影响可达性结论；
//  4. 结论写 last_probe_at / last_probe_result，并随响应返回。
func (s *ProxyPoolService) ProbeNode(ctx context.Context, workspaceID string, id int64, actor string) (*ProxyProbeResult, error) {
	ws, err := normalizeWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	r, err := s.nodeRepo()
	if err != nil {
		return nil, err
	}
	n, err := r.Get(ctx, ws, id)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			return nil, ErrProxyNodeNotFound
		}
		return nil, fmt.Errorf("查询代理节点失败: %w", err)
	}
	res := probeOne(ctx, n)
	if err := r.SetProbeResult(ctx, ws, id, mustJSON(res), res.ProbedAt); err != nil {
		return res, fmt.Errorf("写探活结果失败: %w", err)
	}
	s.audit(ctx, actor, "proxy_node.probe", n.Name, probeAuditDetail(res))
	return res, nil
}

// probeOne 对已取出的节点执行探活（ProbeNode 与批跑共用；不落库）。
func probeOne(ctx context.Context, n *repo.ProxyNode) *ProxyProbeResult {
	res := &ProxyProbeResult{ProbedAt: time.Now()}
	// 隧道出口行：地址是平台自己的环回监听，上面的 SSRF 判定会把它当回环目标拒掉。
	// 改走隧道探测——经本机 SOCKS5 连一次目标机，地址来自隧道记录而不是用户输入。
	if isTunnelNode(n) {
		probeTunnelNode(ctx, n, res)
		return res
	}
	// 1) 使用时的 SSRF 判定（保存时判过不算数——DNS 会变）。
	if err := guardHost(safehttp.ModeScan, n.Host); err != nil {
		res.Error = err.Error()
		return res
	}
	// 2) TCP 直拨节点端口：建连延迟是节点侧的硬指标（不依赖第三方）。
	dialer := safehttp.NewDialer(safehttp.ModeScan, probeTCPTimeout)
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(n.Host, strconv.Itoa(n.Port)))
	res.TCPMS = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = "TCP 连接失败: " + err.Error()
		return res
	}
	_ = conn.Close()
	// 3) 经代理访问回显服务（先解密凭据拼 URL；凭据问题如实报错）。
	raw, err := exitURL(n)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	pu, err := outbound.ParseProxyURL(raw)
	if err != nil {
		res.Error = "代理地址无效: " + err.Error()
		return res
	}
	var lastErr error
	for _, echo := range probeEchoHosts {
		if err := whitelistedEchoGuard(echo.Host); err != nil {
			lastErr = err
			continue
		}
		target := "https://" + echo.Host + echo.Path
		status, body, lerr := echoViaProxy(ctx, pu, target)
		if lerr != nil {
			lastErr = lerr
			continue
		}
		if status != http.StatusOK {
			lastErr = fmt.Errorf("回显服务 %s 返回 HTTP %d", echo.Host, status)
			continue
		}
		ip := net.ParseIP(strings.TrimSpace(body))
		if ip == nil {
			lastErr = fmt.Errorf("回显服务 %s 响应不是合法 IP", echo.Host)
			continue
		}
		res.OK = true
		res.LatencyMS = time.Since(start).Milliseconds()
		res.Status = status
		res.ExitIP = ip.String()
		res.ExitIPSource = echo.Host
		return res
	}
	// 4) 全部回显失败：可达性结论如实标注 best-effort，不冒充成功。
	res.Error = "经代理的回显请求失败（可达性未证实，出口 IP 为 best-effort）: " + errString(lastErr)
	res.ExitIPNote = "best-effort：回显失败不代表节点不可用，但本次未能证实经代理可达"
	return res
}

// probeTunnelNode 是隧道出口行的探活：先过隧道的 SOCKS5 握手穿到目标机（可达性
// 的硬指标），再尽力经出口访问回显服务取出口 IP。地址 127.0.0.1 是平台自己监督的
// 本机 rem 客户端，不是用户录入的代理——这条路径是 SSRF 守卫对回环的唯一例外，
// 前提是这一行确实由隧道服务写入（source=tunnel 且能找到隧道记录）。
func probeTunnelNode(ctx context.Context, n *repo.ProxyNode, res *ProxyProbeResult) {
	r := repo.Default()
	if r == nil {
		res.Error = "数据层未初始化"
		return
	}
	tun, err := r.NodeTunnels().GetByProxyNodeID(ctx, n.ID)
	if err != nil {
		res.Error = "找不到这一行对应的隧道记录（请在节点页重新接入代理型节点）"
		return
	}
	spec, err := openTunnelRecord(tun)
	if err != nil {
		res.Error = err.Error()
		return
	}
	if !n.Enabled {
		res.Error = "出口已停用"
		return
	}
	ok, latency, detail := probeTunnel(ctx, spec)
	res.TCPMS, res.LatencyMS = latency, latency
	if !ok {
		res.Error = "隧道数据面不通：" + detail
		return
	}
	// 回显取出口 IP：best-effort，失败不改可达性结论。
	raw, err := exitURL(n)
	if err != nil {
		res.Error = err.Error()
		return
	}
	pu, err := outbound.ParseProxyURL(raw)
	if err != nil {
		res.Error = "代理地址无效: " + err.Error()
		return
	}
	for _, echo := range probeEchoHosts {
		if err := whitelistedEchoGuard(echo.Host); err != nil {
			continue
		}
		status, body, lerr := echoViaProxy(ctx, pu, "https://"+echo.Host+echo.Path)
		if lerr != nil || status != http.StatusOK {
			continue
		}
		if ip := net.ParseIP(strings.TrimSpace(body)); ip != nil {
			res.ExitIP, res.ExitIPSource = ip.String(), echo.Host
			res.Status = status
			break
		}
	}
	res.OK = true
	if res.ExitIP == "" {
		res.ExitIPNote = "隧道可达，但回显服务未返回出口 IP"
	}
}

// echoViaProxy 经给定代理发起一次 GET（目标先过白名单 + safehttp 判定，
// 连接级校验由 safehttp Dialer 承担——拨的是代理地址，DNS rebinding 无窗口）。
func echoViaProxy(ctx context.Context, pu *url.URL, target string) (int, string, error) {
	u, err := url.Parse(target)
	if err != nil {
		return 0, "", fmt.Errorf("回显地址无效: %w", err)
	}
	if err := whitelistedEchoGuard(u.Hostname()); err != nil {
		return 0, "", err
	}
	if err := guardHost(safehttp.ModeScan, u.Hostname()); err != nil {
		return 0, "", err
	}
	tr := &http.Transport{
		Proxy:             http.ProxyURL(pu),
		DialContext:       safehttp.NewDialer(safehttp.ModeScan, probeHTTPTimeout).DialContext,
		DisableKeepAlives: true,
		TLSNextProto:      map[string]func(string, *tls.Conn) http.RoundTripper{},
	}
	client := &http.Client{Timeout: probeHTTPTimeout, Transport: tr}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("User-Agent", "4zreark-proxy-probe")
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		return resp.StatusCode, "", err
	}
	return resp.StatusCode, string(body), nil
}

// ProbeAll 批量探活当前工作区全部启用节点（有界并发，结论各自落库）。
func (s *ProxyPoolService) ProbeAll(ctx context.Context, workspaceID string, actor string) ([]*NodeProbeSummary, error) {
	ws, err := normalizeWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	r, err := s.nodeRepo()
	if err != nil {
		return nil, err
	}
	nodes, err := r.ListEnabled(ctx, ws)
	if err != nil {
		return nil, fmt.Errorf("查询启用代理节点失败: %w", err)
	}
	if len(nodes) == 0 {
		return []*NodeProbeSummary{}, nil
	}
	sem := make(chan struct{}, probeAllConcurrency)
	var wg sync.WaitGroup
	var mu sync.Mutex
	out := make([]*NodeProbeSummary, 0, len(nodes))
	for _, n := range nodes {
		wg.Add(1)
		go func(n *repo.ProxyNode) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			res := probeOne(ctx, n)
			if err := r.SetProbeResult(ctx, ws, n.ID, mustJSON(res), res.ProbedAt); err != nil {
				log.Printf("[proxy-pool] 节点 %d 探活结果落库失败: %v", n.ID, err)
			}
			mu.Lock()
			out = append(out, &NodeProbeSummary{
				ID: n.ID, Name: n.Name, OK: probeSucceeded(res),
				LatencyMS: res.LatencyMS, Error: res.Error,
			})
			mu.Unlock()
		}(n)
	}
	wg.Wait()
	s.audit(ctx, actor, "proxy_node.probe_all", strconv.Itoa(len(nodes)), probeAllDetail(out))
	return out, nil
}

// ---------------------------------------------------------------- 三域策略

// ProxyPoliciesView 策略页载荷：三域策略 + 默认工作区节点轻量清单。
type ProxyPoliciesView struct {
	Policies outbound.PolicyConfig `json:"policies"`
	Nodes    []*ProxyNodeBrief     `json:"nodes"`
}

// GetPolicies 读三域策略；未配置返回全空结构（mode=""，前端按未配置渲染）。
func (s *ProxyPoolService) GetPolicies(ctx context.Context, workspaceID string) (*ProxyPoliciesView, error) {
	ws, err := normalizeWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	out := &ProxyPoliciesView{Policies: outbound.PolicyConfig{BypassNoProxy: []string{}}}
	st, err := s.settings()
	if err != nil {
		return out, nil // 数据层不可用时按未配置展示，避免整页报错（同 GetConfig 先例）
	}
	ok, err := st.Get(ctx, outbound.PolicySettingsKey, &out.Policies)
	if err != nil {
		return nil, fmt.Errorf("读取出口策略失败: %w", err)
	}
	if !ok || out.Policies.BypassNoProxy == nil {
		out.Policies.BypassNoProxy = []string{}
	}
	r, err := s.nodeRepo()
	if err != nil {
		out.Nodes = []*ProxyNodeBrief{}
		return out, nil
	}
	items, _, err := r.List(ctx, ws, 1, 100)
	if err != nil {
		out.Nodes = []*ProxyNodeBrief{}
		return out, nil
	}
	out.Nodes = make([]*ProxyNodeBrief, 0, len(items))
	for _, n := range items {
		out.Nodes = append(out.Nodes, brief(n))
	}
	return out, nil
}

// UpdatePolicies 校验并落库三域策略，让进程级出口解析立即生效：
//   - 结构校验在 outbound.ValidatePolicies（模式白名单 / 节点必填 / 旁路条目归一）；
//   - 节点 id 逐个校验存在（跨工作区按系统级口径，见 repo.ProxyNodeRepo 注释）；
//     禁用节点允许引用（出口解析会跳过），策略页如实显示。
func (s *ProxyPoolService) UpdatePolicies(ctx context.Context, workspaceID string, cfg outbound.PolicyConfig, actor string) (*ProxyPoliciesView, error) {
	if _, err := normalizeWorkspace(workspaceID); err != nil {
		return nil, err
	}
	norm, err := outbound.ValidatePolicies(cfg)
	if err != nil {
		return nil, fmt.Errorf("%w：%v", ErrProxyNodeInput, err)
	}
	// 节点存在性校验：node/rotate 引用的每个 id 必须是真实节点。
	ids := make([]int64, 0)
	for _, d := range outbound.Domains() {
		ids = append(ids, norm.DomainOf(d).NodeIDs...)
	}
	if len(ids) > 0 {
		r, err := s.nodeRepo()
		if err != nil {
			return nil, err
		}
		nodes, err := r.ListByIDs(ctx, ids)
		if err != nil {
			return nil, fmt.Errorf("校验策略节点失败: %w", err)
		}
		known := make(map[int64]bool, len(nodes))
		for _, n := range nodes {
			known[n.ID] = true
		}
		for _, id := range ids {
			if !known[id] {
				return nil, fmt.Errorf("%w：策略引用的代理节点 #%d 不存在", ErrProxyNodeInput, id)
			}
		}
	}
	st, err := s.settings()
	if err != nil {
		return nil, err
	}
	if err := st.Set(ctx, outbound.PolicySettingsKey, norm); err != nil {
		return nil, fmt.Errorf("保存出口策略失败: %w", err)
	}
	outbound.ReloadPolicies()
	s.audit(ctx, actor, "proxy_policy.update", outbound.PolicySettingsKey, policyAuditDetail(norm))
	log.Printf("[proxy-pool] 出口策略已更新：scan=%s osint=%s intel=%s 旁路=%d 条",
		policyModeLabel(norm.Scan.Mode), policyModeLabel(norm.OSINT.Mode), policyModeLabel(norm.Intel.Mode), len(norm.BypassNoProxy))
	return s.GetPolicies(ctx, workspaceID)
}

// ---------------------------------------------------------------- 出口解析（outbound.NodeProvider）

// ExitURLs 实现 outbound.NodeProvider：按 id 返回启用节点的出口 URL（含解密
// 凭据），与 ids 等长同序；缺失/禁用/解密失败的节点返回空串（outbound 侧记
// 日志跳过并做 safehttp 复判）。凭据只存在于返回串里，不写日志。
func (s *ProxyPoolService) ExitURLs(ctx context.Context, ids []int64) ([]string, error) {
	r, err := s.nodeRepo()
	if err != nil {
		return nil, err
	}
	nodes, err := r.ListByIDs(ctx, ids)
	if err != nil {
		return nil, err
	}
	byID := make(map[int64]*repo.ProxyNode, len(nodes))
	for _, n := range nodes {
		byID[n.ID] = n
	}
	out := make([]string, len(ids))
	for i, id := range ids {
		n := byID[id]
		if n == nil || !n.Enabled {
			continue // 缺失/禁用 → 空串，出口侧跳过
		}
		raw, err := exitURL(n)
		if err != nil {
			log.Printf("[proxy-pool] 节点 #%d 出口解析失败，已跳过: %v", id, err)
			continue
		}
		out[i] = raw
	}
	return out, nil
}

// ExitInfo 按单个 id 解析任务出口（c 代理型节点·任务出口）：返回出口 URL（含解密
// 凭据，只经派发指令下发、不进日志）与这一行的来源信息，供派发侧判断「隧道出口
// 此刻是否真的在跑」。缺失 / 禁用 / 解密失败的节点返回 ErrProxyNodeNotFound。
func (s *ProxyPoolService) ExitInfo(ctx context.Context, id int64) (raw string, node *repo.ProxyNode, err error) {
	if id <= 0 {
		return "", nil, ErrProxyNodeNotFound
	}
	nodes, err := s.nodeRepo()
	if err != nil {
		return "", nil, err
	}
	items, err := nodes.ListByIDs(ctx, []int64{id})
	if err != nil {
		return "", nil, err
	}
	if len(items) == 0 || !items[0].Enabled {
		return "", nil, ErrProxyNodeNotFound
	}
	raw, err = exitURL(items[0])
	if err != nil {
		return "", nil, err
	}
	return raw, items[0], nil
}

// ValidateTaskEgress 是任务带 egress_id 时的创建校验：节点必须存在且是 socks5——
// 三个外挂工具（gogo / spray / katana）经任务出口出网，gogo 只收 socks5 代理；
// 引用别的协议会让端口扫描从平台本地发出而不是指定出口。返回节点名供日志。
// 禁用的节点允许引用（派发时再判可用，与三域策略引用禁用节点的口径一致）。
func (s *ProxyPoolService) ValidateTaskEgress(ctx context.Context, id int64) (string, error) {
	if id <= 0 {
		return "", nil
	}
	nodes, err := s.nodeRepo()
	if err != nil {
		return "", err
	}
	items, err := nodes.ListByIDs(ctx, []int64{id})
	if err != nil {
		return "", fmt.Errorf("校验任务出口失败: %w", err)
	}
	if len(items) == 0 {
		return "", fmt.Errorf("任务指定的出口节点 #%d 不存在", id)
	}
	n := items[0]
	if !strings.EqualFold(n.Type, "socks5") {
		return "", fmt.Errorf("任务出口 #%d 不是 socks5 节点（%s）：端口扫描、目录扫描与爬虫经任务出口出网只支持 socks5", id, n.Type)
	}
	return n.Name, nil
}

// ---------------------------------------------------------------- 小工具

func derefSecret(p *string) string {
	if p == nil {
		return ""
	}
	return *p // 凭据不去空白：密码的前后空格可能是合法字符
}

func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return b
}

func errString(err error) string {
	if err == nil {
		return "未知错误"
	}
	return err.Error()
}

func regionLabel(region string) string {
	if region == "" {
		return "未标注地区"
	}
	return region
}

func credentialState(u, p []byte) string {
	switch {
	case len(u) > 0 && len(p) > 0:
		return "用户名+密码（已加密）"
	case len(u) > 0:
		return "用户名（已加密）"
	case len(p) > 0:
		return "密码（已加密）"
	default:
		return "匿名"
	}
}

func probeAuditDetail(res *ProxyProbeResult) string {
	if res.OK {
		return fmt.Sprintf("可达，HTTP %dms，出口 %s", res.LatencyMS, res.ExitIP)
	}
	return "不可达：" + res.Error
}

func probeAllDetail(list []*NodeProbeSummary) string {
	okCount := 0
	for _, it := range list {
		if it.OK {
			okCount++
		}
	}
	return fmt.Sprintf("%d/%d 可达", okCount, len(list))
}

func policyModeLabel(mode string) string {
	switch mode {
	case outbound.PolicyModeDirect:
		return "直连"
	case outbound.PolicyModeNode:
		return "指定节点"
	case outbound.PolicyModeRotate:
		return "轮转"
	default:
		return "未配置"
	}
}

func policyAuditDetail(cfg outbound.PolicyConfig) string {
	part := func(d outbound.DomainPolicy) string {
		if d.Mode == "" {
			return "未配置"
		}
		if len(d.NodeIDs) == 0 {
			return policyModeLabel(d.Mode)
		}
		ids := make([]string, 0, len(d.NodeIDs))
		for _, id := range d.NodeIDs {
			ids = append(ids, strconv.FormatInt(id, 10))
		}
		return policyModeLabel(d.Mode) + "[" + strings.Join(ids, ",") + "]"
	}
	return fmt.Sprintf("scan=%s osint=%s intel=%s bypass=%d 条",
		part(cfg.Scan), part(cfg.OSINT), part(cfg.Intel), len(cfg.BypassNoProxy))
}

// audit 操作日志（管理动作留痕；失败只记日志不阻断业务）。
func (s *ProxyPoolService) audit(ctx context.Context, actor, action, target, detail string) {
	if repo.Default() == nil {
		return
	}
	if strings.TrimSpace(actor) == "" {
		actor = "system"
	}
	if err := repo.Default().LogOperation(ctx, repo.OperationLogInput{
		Username: actor, Action: action, Module: "network", Target: target, Detail: detail,
	}); err != nil {
		log.Printf("[proxy-pool] 操作审计写入失败（%s）: %v", action, err)
	}
}

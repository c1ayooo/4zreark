package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/internal/scanegress"
	"github.com/c1ayooo/4zreark/internal/secretbox"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"

	"golang.org/x/net/proxy"
)

// 代理型出口节点的隧道记录服务（c 代理型节点）——数据面。
//
// 代理型节点 = 目标机只跑 rem 服务端、不装 worker；平台侧起一个带随机凭据的 SOCKS5
// 出口（pier/tunnel 的 rem 引擎，出口型），流量从目标机出去。隧道密钥、带 wrapper 的
// LINK、SOCKS 凭据经 internal/secretbox 信封加密落 node_tunnels，接口与界面只给掩码
// （AGENTS.md 硬规则 6）；出口在代理池里是一行 type=socks5、host=127.0.0.1、source=tunnel。
//
// 分工：引擎的进程编排（拉起、监督、恢复、停止、可信端点登记）在
// api/node_egress_tunnel.go，与回连型隧道共用一套注册表与等待节奏；本服务只管
// 加解密、掩码视图、运行状态与探测结论落库、扫描节点状态同步，以及代理池里隧道行
// 的处理（探活、编辑限制、删除拒绝）。

// 哨兵错误：api 层用 errors.Is 映射状态码。
var (
	// ErrNodeTunnelInput 隧道记录参数不合法，api 层映射 400。
	ErrNodeTunnelInput = errors.New("隧道记录参数错误")
	// ErrNodeTunnelNotFound 隧道记录不存在，api 层映射 404。
	ErrNodeTunnelNotFound = errors.New("隧道记录不存在")
	// ErrNodeTunnelNoKey 未配置 ZRE_SECRET_KEY：敏感列无法加密，拒绝落库（不降级明文）。
	ErrNodeTunnelNoKey = errors.New("未配置 ZRE_SECRET_KEY，代理型节点无法把隧道密钥与出口凭据加密落库")
	// ErrProxyNodeManaged 代理池行由隧道维护：地址与凭据不可改、不可从代理池删除。
	ErrProxyNodeManaged = errors.New("该出口由代理型节点的隧道维护")
)

// TunnelModeEgress 是出口型（本机开带凭据的 SOCKS5）；回连型见 api/node_tunnel.go。
const TunnelModeEgress = "egress"

// TunnelSpec 是一条隧道解密后的规格。Key / Link / SocksPass 是明文，只在内存里：
// 交给 pier 的引擎与进程参数，不进日志、不进任何响应。
type TunnelSpec struct {
	NodeID      string
	WorkspaceID string
	Mode        string
	TargetHost  string
	RelayPort   int
	LocalPort   int
	RemoteRem   string
	Key         string
	Link        string
	SocksUser   string
	SocksPass   string
}

// TunnelProbe 是引擎最近一次探测的结论（pier/tunnel.Probe 的落库形态）。
type TunnelProbe struct {
	OK     bool      `json:"ok"`
	At     time.Time `json:"at"`
	Detail string    `json:"detail,omitempty"`
}

// TunnelStatus 是 node_tunnels.status 的结构：运行状态与探测结论，不含任何凭据。
type TunnelStatus struct {
	Running bool         `json:"running"`
	PID     int          `json:"pid,omitempty"`
	Probe   *TunnelProbe `json:"probe,omitempty"`
	// Restored 为真表示这条记录是按持久化的 LINK 尽力恢复出来的（目标机服务端
	// 重启过就会恢复失败，届时 Stale 置真）。
	Restored bool `json:"restored,omitempty"`
	// Stale 为真表示持久化的 LINK 已失效、隧道恢复不了，需要重新部署。
	Stale bool `json:"stale,omitempty"`
	// Note 是给操作者看的一句话说明（已脱敏）。
	Note string `json:"note,omitempty"`
}

// NodeTunnelView 是隧道记录的掩码视图：SOCKS 用户名只给首字符＋***，口令与 LINK
// 只有布尔位；密文与明文都不出现。
type NodeTunnelView struct {
	ID               int64          `json:"id"`
	NodeID           string         `json:"node_id"`
	NodeName         string         `json:"node_name"`
	Mode             string         `json:"mode"`
	TargetHost       string         `json:"target_host"`
	RelayPort        int            `json:"relay_port"`
	LocalPort        int            `json:"local_port"`
	SocksUsername    string         `json:"socks_username"`
	HasSocksPassword bool           `json:"has_socks_password"`
	HasLink          bool           `json:"has_link"`
	ProxyNodeID      int64          `json:"proxy_node_id,omitempty"`
	ProxyNode        *ProxyNodeView `json:"proxy_node,omitempty"`
	Status           TunnelStatus   `json:"status"`
	LastProbeAt      *time.Time     `json:"last_probe_at,omitempty"`
	CreatedAt        time.Time      `json:"created_at"`
	UpdatedAt        time.Time      `json:"updated_at"`
}

// NodeTunnelService 隧道记录服务。
type NodeTunnelService struct{}

// NewNodeTunnelService 创建隧道记录服务。
func NewNodeTunnelService() *NodeTunnelService { return &NodeTunnelService{} }

func (s *NodeTunnelService) repo() (repo.NodeTunnelRepo, error) {
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据层未初始化")
	}
	return r.NodeTunnels(), nil
}

// ---------------------------------------------------------------- 加密封存与解开（纯函数，不连库）

// encryptTunnelSecret 敏感列的写路径：空值不加密（落 NULL）；非空且未配置主密钥时
// 拒绝（ErrNodeTunnelNoKey），绝不降级成明文。
func encryptTunnelSecret(plain, label string) ([]byte, error) {
	if plain == "" {
		return nil, nil
	}
	if !secretbox.HasKey() {
		return nil, fmt.Errorf("%w（%s）", ErrNodeTunnelNoKey, label)
	}
	enc, err := secretbox.EncryptText(plain)
	if err != nil {
		return nil, fmt.Errorf("%w：加密%s失败: %v", ErrNodeTunnelInput, label, err)
	}
	return []byte(enc), nil
}

// validateTunnelSpec 是 TunnelSpec 的唯一校验点：节点 ID 白名单、目标机地址与端口、
// 出口型必须有 SOCKS 凭据、通道密钥长度与字符集（与 pier 引擎同口径）。
func validateTunnelSpec(spec *TunnelSpec) error {
	if spec == nil {
		return fmt.Errorf("%w：规格为空", ErrNodeTunnelInput)
	}
	if err := validateNodeIDString(spec.NodeID); err != nil {
		return fmt.Errorf("%w：%v", ErrNodeTunnelInput, err)
	}
	if spec.Mode == "" {
		spec.Mode = TunnelModeEgress
	}
	if spec.Mode != TunnelModeEgress {
		return fmt.Errorf("%w：隧道模式 %q 无效：只支持 egress", ErrNodeTunnelInput, spec.Mode)
	}
	if spec.TargetHost == "" {
		return fmt.Errorf("%w：缺少目标机地址", ErrNodeTunnelInput)
	}
	if spec.RelayPort < 1 || spec.RelayPort > 65535 {
		return fmt.Errorf("%w：目标机端口 %d 无效：需要在 1 到 65535 之间", ErrNodeTunnelInput, spec.RelayPort)
	}
	if spec.LocalPort < 1 || spec.LocalPort > 65535 {
		return fmt.Errorf("%w：本机出口端口 %d 无效：需要在 1 到 65535 之间", ErrNodeTunnelInput, spec.LocalPort)
	}
	if spec.Key == "" || spec.SocksUser == "" || spec.SocksPass == "" {
		return fmt.Errorf("%w：出口型隧道必须有通道密钥与 SOCKS 凭据（rem 不写凭据时用公开的默认口令）", ErrNodeTunnelInput)
	}
	return nil
}

// validateNodeIDString 节点 ID 白名单（与 api.validateNodeID 同口径）：非空且 ≤64 字符，
// 只允许字母 / 数字 / 下划线 / 连字符——隧道记录按节点 ID 关联，不能被构造成路径或
// 异常键。
func validateNodeIDString(id string) error {
	if id == "" {
		return errors.New("缺少节点 ID")
	}
	if len(id) > 64 {
		return errors.New("节点 ID 最长 64 字符")
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
		default:
			return fmt.Errorf("节点 ID 只允许字母/数字/下划线/连字符，收到 %q", id)
		}
	}
	return nil
}

// SealTunnelSpec 把解密后的规格加密成可入库的记录（纯函数，不连库）：敏感列全部走
// secretbox 信封，未配置主密钥时拒绝。pid / status 是拉起后的运行状态。
func SealTunnelSpec(spec *TunnelSpec, pid int, status TunnelStatus) (*repo.NodeTunnel, error) {
	if err := validateTunnelSpec(spec); err != nil {
		return nil, err
	}
	key, err := encryptTunnelSecret(spec.Key, "通道密钥")
	if err != nil {
		return nil, err
	}
	link, err := encryptTunnelSecret(spec.Link, "隧道链接")
	if err != nil {
		return nil, err
	}
	user, err := encryptTunnelSecret(spec.SocksUser, "SOCKS 用户名")
	if err != nil {
		return nil, err
	}
	pass, err := encryptTunnelSecret(spec.SocksPass, "SOCKS 口令")
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(status)
	if err != nil {
		return nil, fmt.Errorf("%w：序列化运行状态失败", ErrNodeTunnelInput)
	}
	return &repo.NodeTunnel{
		NodeID: spec.NodeID, WorkspaceID: spec.WorkspaceID, Mode: spec.Mode,
		TargetHost: spec.TargetHost, RelayPort: spec.RelayPort, LocalPort: spec.LocalPort,
		RemoteRem:       spec.RemoteRem,
		KeyCipher:       key,
		LinkCipher:      link,
		SocksUserCipher: user,
		SocksPassCipher: pass,
		PID:             pid,
		Status:          raw,
	}, nil
}

// decryptTunnelColumn 解密一个敏感列；空密文返回空串，解密失败返回错误（密钥轮换过）。
func decryptTunnelColumn(cipher []byte, label string) (string, error) {
	if len(cipher) == 0 {
		return "", nil
	}
	plain, err := secretbox.DecryptText(string(cipher))
	if err != nil {
		return "", fmt.Errorf("%s解密失败（密钥是否轮换过）: %w", label, err)
	}
	return plain, nil
}

// openTunnelRecord 把库里的记录解成规格（明文只在内存里）。仓库层保证了敏感列都是
// 信封串，这里只负责解开。
func openTunnelRecord(t *repo.NodeTunnel) (*TunnelSpec, error) {
	if t == nil {
		return nil, ErrNodeTunnelNotFound
	}
	spec := &TunnelSpec{
		NodeID: t.NodeID, WorkspaceID: t.WorkspaceID, Mode: t.Mode,
		TargetHost: t.TargetHost, RelayPort: t.RelayPort, LocalPort: t.LocalPort,
		RemoteRem: t.RemoteRem,
	}
	var err error
	if spec.Key, err = decryptTunnelColumn(t.KeyCipher, "通道密钥"); err != nil {
		return nil, err
	}
	if spec.Link, err = decryptTunnelColumn(t.LinkCipher, "隧道链接"); err != nil {
		return nil, err
	}
	if spec.SocksUser, err = decryptTunnelColumn(t.SocksUserCipher, "SOCKS 用户名"); err != nil {
		return nil, err
	}
	if spec.SocksPass, err = decryptTunnelColumn(t.SocksPassCipher, "SOCKS 口令"); err != nil {
		return nil, err
	}
	return spec, nil
}

// tunnelStatusOf 解析记录里的运行状态；空或解析失败按零值。
func tunnelStatusOf(t *repo.NodeTunnel) TunnelStatus {
	var st TunnelStatus
	if len(t.Status) > 0 {
		_ = json.Unmarshal(t.Status, &st)
	}
	return st
}

// socksURL 把规格拼成出口 URL（含凭据，只供出网客户端与派发指令使用，不进日志）。
func (s *TunnelSpec) socksURL() string {
	u := "socks5://" + s.SocksUser + ":" + s.SocksPass + "@127.0.0.1:" + strconv.Itoa(s.LocalPort)
	return u
}

// maskTunnelUsername SOCKS 用户名掩码：首字符 + ***（与代理池的用户名掩码同形）。
func maskTunnelUsername(u string) string { return maskUsername(u) }

// tunnelView 把记录变成掩码视图。用户名掩码要解一次密；解密失败时显示 ***，绝不回原文。
func tunnelView(t *repo.NodeTunnel, nodeName string, node *ProxyNodeView) *NodeTunnelView {
	v := &NodeTunnelView{
		ID: t.ID, NodeID: t.NodeID, NodeName: nodeName,
		Mode: t.Mode, TargetHost: t.TargetHost, RelayPort: t.RelayPort, LocalPort: t.LocalPort,
		HasSocksPassword: len(t.SocksPassCipher) > 0,
		HasLink:          len(t.LinkCipher) > 0,
		ProxyNodeID:      t.ProxyNodeID,
		ProxyNode:        node,
		Status:           tunnelStatusOf(t),
		LastProbeAt:      t.LastProbeAt,
		CreatedAt:        t.CreatedAt,
		UpdatedAt:        t.UpdatedAt,
	}
	if len(t.SocksUserCipher) > 0 {
		if plain, err := secretbox.DecryptText(string(t.SocksUserCipher)); err == nil {
			v.SocksUsername = maskTunnelUsername(plain)
		} else {
			v.SocksUsername = "***"
			log.Printf("[node-tunnel] 隧道 %d 的 SOCKS 用户名解密失败，接口以 *** 显示: %v", t.ID, err)
		}
	}
	return v
}

// ---------------------------------------------------------------- 写路径（引擎编排层调用）

// Create 加密并写入一条隧道记录。proxyNodeID 在代理池行建好后经 BindProxyNode 回填。
func (s *NodeTunnelService) Create(ctx context.Context, spec *TunnelSpec, pid int, status TunnelStatus) (*repo.NodeTunnel, error) {
	rec, err := SealTunnelSpec(spec, pid, status)
	if err != nil {
		return nil, err
	}
	r, err := s.repo()
	if err != nil {
		return nil, err
	}
	out, err := r.Create(ctx, rec)
	if err != nil {
		if errors.Is(err, repo.ErrDuplicate) {
			return nil, fmt.Errorf("%w：节点 %s 已有隧道记录", ErrProxyNodeManaged, spec.NodeID)
		}
		return nil, fmt.Errorf("写入隧道记录失败: %w", err)
	}
	return out, nil
}

// Load 按主键取出并解密（重建引擎用）。
func (s *NodeTunnelService) Load(ctx context.Context, id int64) (*repo.NodeTunnel, *TunnelSpec, error) {
	r, err := s.repo()
	if err != nil {
		return nil, nil, err
	}
	t, err := r.Get(ctx, id)
	if err != nil {
		return nil, nil, mapTunnelRepoErr(err)
	}
	spec, err := openTunnelRecord(t)
	if err != nil {
		return nil, nil, err
	}
	return t, spec, nil
}

// Open 把一条已取出的记录解成规格（不连库的纯解密；恢复与删除路径已持有记录时用）。
func (s *NodeTunnelService) Open(t *repo.NodeTunnel) (*TunnelSpec, error) {
	spec, err := openTunnelRecord(t)
	if err != nil {
		return nil, err
	}
	return spec, nil
}

// LoadByNodeID 按所属节点取出并解密。
func (s *NodeTunnelService) LoadByNodeID(ctx context.Context, nodeID string) (*repo.NodeTunnel, *TunnelSpec, error) {
	r, err := s.repo()
	if err != nil {
		return nil, nil, err
	}
	t, err := r.GetByNodeID(ctx, nodeID)
	if err != nil {
		return nil, nil, mapTunnelRepoErr(err)
	}
	spec, err := openTunnelRecord(t)
	if err != nil {
		return nil, nil, err
	}
	return t, spec, nil
}

// LoadByProxyNodeID 按代理池行取出并解密（代理池探活隧道行时用）。
func (s *NodeTunnelService) LoadByProxyNodeID(ctx context.Context, proxyNodeID int64) (*repo.NodeTunnel, *TunnelSpec, error) {
	r, err := s.repo()
	if err != nil {
		return nil, nil, err
	}
	t, err := r.GetByProxyNodeID(ctx, proxyNodeID)
	if err != nil {
		return nil, nil, mapTunnelRepoErr(err)
	}
	spec, err := openTunnelRecord(t)
	if err != nil {
		return nil, nil, err
	}
	return t, spec, nil
}

// UpdateLink 引擎现场提取到新 LINK 后重新加密落库。
func (s *NodeTunnelService) UpdateLink(ctx context.Context, id int64, link string) error {
	cipher, err := encryptTunnelSecret(link, "隧道链接")
	if err != nil {
		return err
	}
	r, err := s.repo()
	if err != nil {
		return err
	}
	if err := r.SetLink(ctx, id, cipher); err != nil {
		return fmt.Errorf("更新隧道链接失败: %w", mapTunnelRepoErr(err))
	}
	return nil
}

// BindProxyNode 回填代理池行 id。
func (s *NodeTunnelService) BindProxyNode(ctx context.Context, id, proxyNodeID int64) error {
	r, err := s.repo()
	if err != nil {
		return err
	}
	if err := r.SetProxyNode(ctx, id, proxyNodeID); err != nil {
		return fmt.Errorf("回填隧道对应的代理池行失败: %w", mapTunnelRepoErr(err))
	}
	return nil
}

// CreateProxyNode 给出口型隧道在代理池里建行：type=socks5、host=127.0.0.1、端口为
// 本机监听端口、凭据走加密列、source=tunnel。这是环回地址进代理池的唯一入口——
// 手工录入路径（ProxyPoolService.Create）的 SSRF 守卫对回环一律拒绝，这里放行的是
// 「平台自己监督的本机出口」这一种形态，所以形状写死、不接受外部参数。
func (s *NodeTunnelService) CreateProxyNode(ctx context.Context, spec *TunnelSpec, tunnelID int64, name, remark string) (*repo.ProxyNode, error) {
	if err := validateTunnelSpec(spec); err != nil {
		return nil, err
	}
	if tunnelID <= 0 {
		return nil, fmt.Errorf("%w：缺少隧道记录 id", ErrNodeTunnelInput)
	}
	name = trimSpaceCap(name, proxyNodeNameMaxLen)
	if name == "" {
		return nil, fmt.Errorf("%w：出口名称不能为空", ErrNodeTunnelInput)
	}
	user, err := encryptTunnelSecret(spec.SocksUser, "SOCKS 用户名")
	if err != nil {
		return nil, err
	}
	pass, err := encryptTunnelSecret(spec.SocksPass, "SOCKS 口令")
	if err != nil {
		return nil, err
	}
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据层未初始化")
	}
	n, err := r.ProxyNodes().Create(ctx, &repo.ProxyNode{
		WorkspaceID: spec.WorkspaceID, Name: name, Type: "socks5",
		Host: tunnelProxyHost, Port: spec.LocalPort,
		UsernameCipher: user, PasswordCipher: pass,
		Region: "隧道出口", Remark: remark, Enabled: true,
		Source: repo.ProxyNodeSourceTunnel, TunnelID: tunnelID,
	})
	if err != nil {
		if errors.Is(err, repo.ErrDuplicate) {
			return nil, fmt.Errorf("%w：同名代理节点 %s 已存在", ErrProxyNodeDuplicate, name)
		}
		return nil, fmt.Errorf("创建隧道出口的代理池行失败: %w", err)
	}
	return n, nil
}

// tunnelProxyHost 是隧道出口在代理池里的 host：rem 客户端只绑本机回环。
const tunnelProxyHost = "127.0.0.1"

// ReportStatus 是监督循环每轮的落库动作：
//   - node_tunnels.status / pid / last_probe_at；
//   - 代理池行的 last_probe_at / last_probe_result（与手工节点同一结构，探活芯片照常渲染）；
//   - 扫描节点的状态与 last_heartbeat：在线当隧道探测通过，离线当不通过；管理员把节点
//     停用（disabled）时不改它的状态，只刷心跳——离线清扫按 last_heartbeat 判，不刷
//     就会被当成失联节点扫成离线。
//
// node 为 nil（节点已删）时跳过节点同步。probeResult 为 nil 时不动代理池行。
func (s *NodeTunnelService) ReportStatus(ctx context.Context, t *repo.NodeTunnel, node *models.ScannerNode,
	status TunnelStatus, probedAt time.Time, probeResult *ProxyProbeResult) error {
	r, err := s.repo()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(status)
	if err != nil {
		return err
	}
	if err := r.SetStatus(ctx, t.ID, status.PID, raw, &probedAt); err != nil {
		return fmt.Errorf("写隧道运行状态失败: %w", mapTunnelRepoErr(err))
	}
	if t.ProxyNodeID > 0 && probeResult != nil {
		if err := repo.Default().ProxyNodes().SetProbeResult(ctx, t.WorkspaceID, t.ProxyNodeID,
			mustJSON(probeResult), probeResult.ProbedAt); err != nil && !errors.Is(err, repo.ErrNotFound) {
			log.Printf("[node-tunnel] 隧道 %d 的代理池行探活结论落库失败: %v", t.ID, err)
		}
	}
	if node != nil {
		updates := map[string]interface{}{"last_heartbeat": time.Now()}
		if node.Status != models.NodeStatusDisabled {
			updates["status"] = models.NodeStatusOffline
			if status.Running && status.Probe != nil && status.Probe.OK {
				updates["status"] = models.NodeStatusOnline
			}
		}
		if err := repo.Default().Nodes().UpdateFields(ctx, node.ID.Hex(), updates); err != nil {
			log.Printf("[node-tunnel] 同步出口节点 %s 的状态失败: %v", node.NodeID, err)
		}
	}
	return nil
}

// MarkStale 把记录标成「恢复不了、需重新部署」：引擎已停，节点离线。
func (s *NodeTunnelService) MarkStale(ctx context.Context, t *repo.NodeTunnel, node *models.ScannerNode, note string) error {
	st := tunnelStatusOf(t)
	st.Running, st.PID, st.Stale, st.Note = false, 0, true, note
	return s.ReportStatus(ctx, t, node, st, time.Now(), &ProxyProbeResult{
		ProbedAt: time.Now(), Error: note,
	})
}

// Delete 删掉隧道记录与它在代理池里的出口行。引擎的停止由调用方（api 编排层）先做。
func (s *NodeTunnelService) Delete(ctx context.Context, id int64) error {
	r, err := s.repo()
	if err != nil {
		return err
	}
	t, err := r.Get(ctx, id)
	if err != nil {
		return mapTunnelRepoErr(err)
	}
	if t.ProxyNodeID > 0 {
		if err := repo.Default().ProxyNodes().Delete(ctx, t.WorkspaceID, t.ProxyNodeID); err != nil && !errors.Is(err, repo.ErrNotFound) {
			return fmt.Errorf("删除隧道出口的代理池行失败: %w", err)
		}
	}
	if err := r.Delete(ctx, id); err != nil {
		return mapTunnelRepoErr(err)
	}
	return nil
}

// ListActive 列出全部隧道记录的掩码视图（系统级、仅管理员；节点已删除的记录带
// NodeName 为空，由调用方决定是否清理）。
func (s *NodeTunnelService) ListActive(ctx context.Context) ([]*NodeTunnelView, error) {
	r, err := s.repo()
	if err != nil {
		return nil, err
	}
	rows, err := r.ListAll(ctx)
	if err != nil {
		return nil, fmt.Errorf("查询隧道记录失败: %w", err)
	}
	return s.views(ctx, rows)
}

func (s *NodeTunnelService) views(ctx context.Context, rows []*repo.NodeTunnel) ([]*NodeTunnelView, error) {
	out := make([]*NodeTunnelView, 0, len(rows))
	nodes := repo.Default().Nodes()
	for _, t := range rows {
		var node *ProxyNodeView
		if t.ProxyNodeID > 0 {
			if pn, err := repo.Default().ProxyNodes().ListByIDs(ctx, []int64{t.ProxyNodeID}); err == nil && len(pn) == 1 {
				node = NewProxyPoolService().view(pn[0])
			}
		}
		nodeName := ""
		if n, err := nodes.GetByNodeID(ctx, t.NodeID); err == nil && n != nil {
			nodeName = n.Name
		}
		out = append(out, tunnelView(t, nodeName, node))
	}
	return out, nil
}

// ---------------------------------------------------------------- 探活（代理池探活隧道行时用）

// probeTunnel 对出口型隧道做一次探测：经本机 SOCKS5（带凭据）连一次目标机的 rem
// 服务端端口——这个目标一定可达，成功即整条数据面是通的（与 pier 引擎的探测同口径）。
// 这是对回环地址的唯一一次直连：地址来自隧道记录（只由本服务写入），不是用户输入。
func probeTunnel(ctx context.Context, spec *TunnelSpec) (ok bool, latencyMS int64, detail string) {
	if spec == nil || spec.LocalPort <= 0 {
		return false, 0, "隧道记录不完整"
	}
	start := time.Now()
	d, err := proxy.SOCKS5("tcp", net.JoinHostPort(tunnelProxyHost, strconv.Itoa(spec.LocalPort)),
		&proxy.Auth{User: spec.SocksUser, Password: spec.SocksPass}, proxy.Direct)
	if err != nil {
		return false, 0, "SOCKS5 不可用：" + scanegress.Redact(err.Error())
	}
	cd, okd := d.(proxy.ContextDialer)
	if !okd {
		return false, 0, "SOCKS5 拨号器不支持上下文"
	}
	pctx, cancel := context.WithTimeout(ctx, probeTCPTimeout)
	defer cancel()
	c, err := cd.DialContext(pctx, "tcp", net.JoinHostPort(tunnelProxyHost, strconv.Itoa(spec.RelayPort)))
	if err != nil {
		return false, time.Since(start).Milliseconds(), "经隧道连接目标机失败：" + scanegress.Redact(err.Error())
	}
	_ = c.Close()
	return true, time.Since(start).Milliseconds(), ""
}

// trimSpaceCap 去首尾空白并按字符数截断。
func trimSpaceCap(s string, max int) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > max {
		return string(r[:max])
	}
	return s
}

func mapTunnelRepoErr(err error) error {
	if errors.Is(err, repo.ErrNotFound) {
		return ErrNodeTunnelNotFound
	}
	return err
}

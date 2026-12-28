package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// 代理型出口节点的隧道记录仓储（c 代理型节点）。DDL 见 docs/sql/migration_node_tunnels.sql。
//
// 凭据红线（AGENTS.md 硬规则 6）：通道密钥、带 wrapper 的 LINK、SOCKS 凭据三列只存
// secretbox 信封串（"enc:v1:…"）的字节形式——ensureCipher 是最后一道闸，不带前缀的
// 值一律拒绝入库，service 层漏加密时在这里报错，而不是悄悄落一份明文。仓储自身
// 不持有密钥、不做加解密，明文只存在于 service 调用栈内；API 响应里只出现掩码。
//
// 运行状态 status 是 jsonb（{running, pid, probe:{ok, at, detail}}），由隧道监督
// 进程定时写入；它不含任何凭据。

// NodeTunnel 一条隧道记录。Ciphertext 字段不带 JSON tag（永不进响应）。
type NodeTunnel struct {
	ID          int64
	NodeID      string
	WorkspaceID string
	// Mode 是本机侧形态：egress（本机开带凭据的 SOCKS5）| callback（预留给回连型）。
	Mode       string
	TargetHost string
	RelayPort  int
	LocalPort  int
	RemoteRem  string
	// 敏感列：secretbox 信封串的字节形式。
	KeyCipher       []byte
	LinkCipher      []byte
	SocksUserCipher []byte
	SocksPassCipher []byte
	// ProxyNodeID 是 egress 形态对应的代理池行（proxy_nodes.id）；0 = 没有。
	ProxyNodeID int64
	// PID 是最近一次已知的本机客户端进程号；0 = 没有进程。
	PID         int
	Status      json.RawMessage
	LastProbeAt *time.Time
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// NodeTunnelRepo 隧道记录仓储对外接口。
type NodeTunnelRepo interface {
	// Create 写入一条记录；同 node_id 重复返回 ErrDuplicate。
	Create(ctx context.Context, t *NodeTunnel) (*NodeTunnel, error)
	// Get 按主键取；不存在返回 ErrNotFound。
	Get(ctx context.Context, id int64) (*NodeTunnel, error)
	// GetByNodeID 按所属节点取；不存在返回 ErrNotFound。
	GetByNodeID(ctx context.Context, nodeID string) (*NodeTunnel, error)
	// GetByProxyNodeID 按代理池行取；不存在返回 ErrNotFound。
	GetByProxyNodeID(ctx context.Context, proxyNodeID int64) (*NodeTunnel, error)
	// ListByNodeIDs 按节点批量取（不分页；ids 为空返回空）。
	ListByNodeIDs(ctx context.Context, nodeIDs []string) ([]*NodeTunnel, error)
	// ListAll 取全部记录（系统级、仅管理员接口与启动恢复用；隧道是平台级资源，
	// 数量与代理型节点数同阶，不分页）。
	ListAll(ctx context.Context) ([]*NodeTunnel, error)
	// SetStatus 写运行状态与最近探测时间；不存在返回 ErrNotFound。
	SetStatus(ctx context.Context, id int64, pid int, status json.RawMessage, probedAt *time.Time) error
	// SetLink 现场提取到新 LINK 后更新密文；不存在返回 ErrNotFound。
	SetLink(ctx context.Context, id int64, linkCipher []byte) error
	// SetProxyNode 回填代理池行 id（建完代理池行后调用）。
	SetProxyNode(ctx context.Context, id, proxyNodeID int64) error
	// Delete 按主键删；不存在返回 ErrNotFound。
	Delete(ctx context.Context, id int64) error
	// DeleteByNodeID 节点删除/吊销时按 node_id 删（没有记录时静默成功）。
	DeleteByNodeID(ctx context.Context, nodeID string) error
}

type nodeTunnelRepo struct{ r *Repo }

// NodeTunnels 返回隧道记录仓储。
func (r *Repo) NodeTunnels() NodeTunnelRepo { return &nodeTunnelRepo{r: r} }

// tunnelSourceValues 是 mode 的合法取值（与表 CHECK 一致）。
var tunnelModeValues = map[string]bool{"egress": true, "callback": true}

// validateTunnelCiphers 敏感列写路径的闸门：通道密钥必填且必须是信封串；LINK 与
// SOCKS 凭据可空，非空时必须是信封串。
func validateTunnelCiphers(key, link, socksUser, socksPass []byte) error {
	if len(key) == 0 {
		return errors.New("隧道通道密钥不能为空")
	}
	for _, c := range []struct {
		name  string
		value []byte
	}{
		{"隧道通道密钥", key},
		{"隧道链接", link},
		{"SOCKS 用户名", socksUser},
		{"SOCKS 口令", socksPass},
	} {
		if err := ensureCipher(c.value, c.name); err != nil {
			return err
		}
	}
	return nil
}

// nodeTunnelColumns 与 scanNodeTunnel 严格同序；带 t. 别名，供 SELECT 用。
const nodeTunnelColumns = `t.id, t.node_id, t.workspace_id, t.mode, t.target_host, t.relay_port,
       t.local_port, t.remote_rem,
       t.key_cipher, coalesce(t.link_cipher, ''::bytea),
       coalesce(t.socks_user_cipher, ''::bytea), coalesce(t.socks_pass_cipher, ''::bytea),
       coalesce(t.proxy_node_id, 0), t.pid, coalesce(t.status, '{}'::jsonb),
       t.last_probe_at, t.created_at, t.updated_at`

// nodeTunnelReturning 仅供 INSERT 的 RETURNING（无别名语境，用表本名）。列序与
// nodeTunnelColumns 严格一致。
const nodeTunnelReturning = `id, node_id, workspace_id, mode, target_host, relay_port,
       local_port, remote_rem,
       key_cipher, coalesce(link_cipher, ''::bytea),
       coalesce(socks_user_cipher, ''::bytea), coalesce(socks_pass_cipher, ''::bytea),
       coalesce(proxy_node_id, 0), pid, coalesce(status, '{}'::jsonb),
       last_probe_at, created_at, updated_at`

func scanNodeTunnel(row pgx.Row) (*NodeTunnel, error) {
	var t NodeTunnel
	if err := row.Scan(&t.ID, &t.NodeID, &t.WorkspaceID, &t.Mode, &t.TargetHost, &t.RelayPort,
		&t.LocalPort, &t.RemoteRem,
		&t.KeyCipher, &t.LinkCipher, &t.SocksUserCipher, &t.SocksPassCipher,
		&t.ProxyNodeID, &t.PID, &t.Status,
		&t.LastProbeAt, &t.CreatedAt, &t.UpdatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &t, nil
}

// mapNodeTunnelDup 把 node_id 唯一约束冲突翻成 ErrDuplicate。
func mapNodeTunnelDup(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrDuplicate
	}
	return err
}

func (r *nodeTunnelRepo) Create(ctx context.Context, t *NodeTunnel) (*NodeTunnel, error) {
	if err := validateTunnelCiphers(t.KeyCipher, t.LinkCipher, t.SocksUserCipher, t.SocksPassCipher); err != nil {
		return nil, err
	}
	if !tunnelModeValues[t.Mode] {
		return nil, fmt.Errorf("隧道模式 %q 无效：只能是 egress 或 callback", t.Mode)
	}
	if t.ProxyNodeID < 0 {
		return nil, errors.New("代理池行 id 不能为负")
	}
	var proxyNodeID *int64
	if t.ProxyNodeID > 0 {
		proxyNodeID = &t.ProxyNodeID
	}
	row := r.r.pool.QueryRow(ctx, `
INSERT INTO node_tunnels (node_id, workspace_id, mode, target_host, relay_port, local_port, remote_rem,
                          key_cipher, link_cipher, socks_user_cipher, socks_pass_cipher, proxy_node_id, pid, status)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14::jsonb)
RETURNING `+nodeTunnelReturning,
		t.NodeID, t.WorkspaceID, t.Mode, t.TargetHost, t.RelayPort, t.LocalPort, t.RemoteRem,
		t.KeyCipher, nullableCipher(t.LinkCipher), nullableCipher(t.SocksUserCipher),
		nullableCipher(t.SocksPassCipher), proxyNodeID, t.PID, jsonbOrEmpty(t.Status))
	out, err := scanNodeTunnel(row)
	if err != nil {
		return nil, mapNodeTunnelDup(err)
	}
	return out, nil
}

// nullableCipher 把空密文落成 NULL（可空的敏感列不存空 bytea）。
func nullableCipher(c []byte) any {
	if len(c) == 0 {
		return nil
	}
	return c
}

// jsonbOrEmpty 把 nil 状态落成空对象。
func jsonbOrEmpty(v json.RawMessage) json.RawMessage {
	if len(v) == 0 {
		return json.RawMessage("{}")
	}
	return v
}

func (r *nodeTunnelRepo) Get(ctx context.Context, id int64) (*NodeTunnel, error) {
	return scanNodeTunnel(r.r.pool.QueryRow(ctx,
		`SELECT `+nodeTunnelColumns+` FROM node_tunnels t WHERE t.id = $1`, id))
}

func (r *nodeTunnelRepo) GetByNodeID(ctx context.Context, nodeID string) (*NodeTunnel, error) {
	if nodeID == "" {
		return nil, ErrNotFound
	}
	return scanNodeTunnel(r.r.pool.QueryRow(ctx,
		`SELECT `+nodeTunnelColumns+` FROM node_tunnels t WHERE t.node_id = $1`, nodeID))
}

func (r *nodeTunnelRepo) GetByProxyNodeID(ctx context.Context, proxyNodeID int64) (*NodeTunnel, error) {
	if proxyNodeID <= 0 {
		return nil, ErrNotFound
	}
	return scanNodeTunnel(r.r.pool.QueryRow(ctx,
		`SELECT `+nodeTunnelColumns+` FROM node_tunnels t WHERE t.proxy_node_id = $1`, proxyNodeID))
}

func (r *nodeTunnelRepo) ListByNodeIDs(ctx context.Context, nodeIDs []string) ([]*NodeTunnel, error) {
	if len(nodeIDs) == 0 {
		return nil, nil
	}
	rows, err := r.r.pool.Query(ctx,
		`SELECT `+nodeTunnelColumns+` FROM node_tunnels t WHERE t.node_id = ANY($1) ORDER BY t.id`, nodeIDs)
	if err != nil {
		return nil, fmt.Errorf("按节点查询隧道记录: %w", err)
	}
	defer rows.Close()
	out := make([]*NodeTunnel, 0, len(nodeIDs))
	for rows.Next() {
		t, serr := scanNodeTunnel(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (r *nodeTunnelRepo) ListAll(ctx context.Context) ([]*NodeTunnel, error) {
	rows, err := r.r.pool.Query(ctx, `SELECT `+nodeTunnelColumns+` FROM node_tunnels t ORDER BY t.id`)
	if err != nil {
		return nil, fmt.Errorf("查询隧道记录: %w", err)
	}
	defer rows.Close()
	out := make([]*NodeTunnel, 0, 8)
	for rows.Next() {
		t, serr := scanNodeTunnel(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (r *nodeTunnelRepo) SetStatus(ctx context.Context, id int64, pid int, status json.RawMessage, probedAt *time.Time) error {
	tag, err := r.r.pool.Exec(ctx, `
UPDATE node_tunnels SET pid = $2, status = $3::jsonb, last_probe_at = coalesce($4, last_probe_at), updated_at = now()
WHERE id = $1`, id, pid, string(jsonbOrEmpty(status)), probedAt)
	if err != nil {
		return fmt.Errorf("写隧道运行状态: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *nodeTunnelRepo) SetLink(ctx context.Context, id int64, linkCipher []byte) error {
	if err := ensureCipher(linkCipher, "隧道链接"); err != nil {
		return err
	}
	tag, err := r.r.pool.Exec(ctx,
		`UPDATE node_tunnels SET link_cipher = $2, updated_at = now() WHERE id = $1`,
		id, nullableCipher(linkCipher))
	if err != nil {
		return fmt.Errorf("更新隧道链接密文: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *nodeTunnelRepo) SetProxyNode(ctx context.Context, id, proxyNodeID int64) error {
	if proxyNodeID <= 0 {
		return errors.New("代理池行 id 无效")
	}
	tag, err := r.r.pool.Exec(ctx,
		`UPDATE node_tunnels SET proxy_node_id = $2, updated_at = now() WHERE id = $1`, id, proxyNodeID)
	if err != nil {
		return fmt.Errorf("回填隧道对应的代理池行: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *nodeTunnelRepo) Delete(ctx context.Context, id int64) error {
	tag, err := r.r.pool.Exec(ctx, `DELETE FROM node_tunnels WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("删除隧道记录: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *nodeTunnelRepo) DeleteByNodeID(ctx context.Context, nodeID string) error {
	if nodeID == "" {
		return nil
	}
	_, err := r.r.pool.Exec(ctx, `DELETE FROM node_tunnels WHERE node_id = $1`, nodeID)
	if err != nil {
		return fmt.Errorf("按节点删除隧道记录: %w", err)
	}
	return nil
}

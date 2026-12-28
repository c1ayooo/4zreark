package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/c1ayooo/4zreark/internal/secretbox"
)

// 代理节点池仓储（P4 出口分域：scan / osint / intel）。DDL 见
// docs/sql/migration_proxy_nodes.sql；三域策略存 app_settings KV
// （network.proxy.policies），由 service 层读写，不经本表。
//
// 凭据红线（AGENTS.md 硬规则 6）：本表只存密文。UsernameCipher /
// PasswordCipher 是 secretbox 信封串（"enc:v1:…"）的字节形式——写入前的
// ensureCipher 是最后一道闸：不带前缀的值一律拒绝入库，service 层漏加密
// 时在这里报错，而不是悄悄落一份明文。仓储自身不持有密钥、不做加解密，
// 明文只存在于 service 层的调用栈内，API 响应里只出现掩码。
//
// 工作区约束（硬规则 7 的工作区版）：CRUD 每条 SQL 都带 workspace_id，
// 跨工作区读写一律 ErrNotFound。ListByIDs 是唯一的例外，且仅服务系统级
// 出口解析与策略校验（app_settings 的三域策略按 id 引用节点，策略本身无
// 工作区维度，管理面为 admin only）——ids 为空返回空、上限 100，
// 不提供「空 ids = 全量」的逃生口。

// ProxyNode 一条代理节点记录。Ciphertext 字段不带 JSON tag（永不进响应）。
type ProxyNode struct {
	ID              int64
	WorkspaceID     string
	Name            string
	Type            string // http | https | socks5
	Host            string
	Port            int
	UsernameCipher  []byte
	PasswordCipher  []byte
	Region          string
	Remark          string
	Enabled         bool
	LastProbeAt     *time.Time
	LastProbeResult json.RawMessage
	CreatedAt       time.Time
	UpdatedAt       time.Time
	// Source 是行的来源：manual 手工录入｜tunnel 代理型节点的隧道出口（c 代理型
	// 节点；只绑 127.0.0.1，地址与凭据由隧道维护，不可经 Update 改动）。
	Source string
	// TunnelID 是 source=tunnel 时指向的 node_tunnels.id；0 = 没有。
	TunnelID int64
}

// 代理池行的来源取值（与表 CHECK 一致）。
const (
	ProxyNodeSourceManual = "manual"
	ProxyNodeSourceTunnel = "tunnel"
)

// ProxyNodeRepo 代理节点池仓储对外接口。
type ProxyNodeRepo interface {
	// Create 建节点；同工作区同名返回 ErrDuplicate。
	Create(ctx context.Context, n *ProxyNode) (*ProxyNode, error)
	// Get 单条（含密文，供 service 解密使用）；跨工作区或不存在返回 ErrNotFound。
	Get(ctx context.Context, workspaceID string, id int64) (*ProxyNode, error)
	// Update 全量更新（密文字段为 nil 时保留原值，供「凭据留空 = 不变」语义）；
	// 跨工作区或不存在返回 ErrNotFound，同名冲突返回 ErrDuplicate。
	Update(ctx context.Context, workspaceID string, id int64, n *ProxyNode) (*ProxyNode, error)
	// Delete 删除节点；跨工作区或不存在返回 ErrNotFound。
	Delete(ctx context.Context, workspaceID string, id int64) error
	// List 按工作区分页列出节点（含密文——列表由 service 层掩码后出 API）。
	List(ctx context.Context, workspaceID string, page, pageSize int) ([]*ProxyNode, int64, error)
	// ListEnabled 按工作区列出启用节点（探活批跑用，不分页）。
	ListEnabled(ctx context.Context, workspaceID string) ([]*ProxyNode, error)
	// ListByIDs 系统级出口解析与策略校验用：按 id 取节点（含禁用，禁用与否由
	// 调用方区分——出口解析跳过禁用节点，策略校验用它判断 id 是否存在），
	// 不分工作区（见包注释例外说明）。ids 为空时返回空切片，绝不展开成全量。
	ListByIDs(ctx context.Context, ids []int64) ([]*ProxyNode, error)
	// SetProbeResult 写探活结论（last_probe_at / last_probe_result）；跨工作区或
	// 不存在返回 ErrNotFound。
	SetProbeResult(ctx context.Context, workspaceID string, id int64, result json.RawMessage, at time.Time) error
}

type proxyNodeRepo struct{ r *Repo }

// ProxyNodes 返回代理节点池仓储。
func (r *Repo) ProxyNodes() ProxyNodeRepo { return &proxyNodeRepo{r: r} }

// ensureCipher 凭据写路径的最后一道闸：非空密文必须带 secretbox 版本前缀。
func ensureCipher(cipher []byte, label string) error {
	if len(cipher) == 0 {
		return nil
	}
	if !strings.HasPrefix(string(cipher), secretbox.Prefix) {
		return fmt.Errorf("%s 未走信封加密（缺 %s 前缀），拒绝入库", label, secretbox.Prefix)
	}
	return nil
}

// proxyNodeColumns 与 scanProxyNode 严格同序；带 n. 别名，供 SELECT 用。
const proxyNodeColumns = `n.id, n.workspace_id, n.name, n.type, n.host, n.port,
       n.username_cipher, n.password_cipher, n.region, n.remark, n.enabled,
       n.last_probe_at, coalesce(n.last_probe_result, '{}'::jsonb),
       n.created_at, n.updated_at,
       coalesce(n.source, 'manual'), coalesce(n.tunnel_id, 0)`

// proxyNodeReturning 仅供 INSERT/UPDATE 的 RETURNING（无别名语境，用表本名）。
// 列序与 proxyNodeColumns 严格一致。
const proxyNodeReturning = `id, workspace_id, name, type, host, port,
       username_cipher, password_cipher, region, remark, enabled,
       last_probe_at, coalesce(last_probe_result, '{}'::jsonb),
       created_at, updated_at,
       coalesce(source, 'manual'), coalesce(tunnel_id, 0)`

func scanProxyNode(row pgx.Row) (*ProxyNode, error) {
	var n ProxyNode
	if err := row.Scan(&n.ID, &n.WorkspaceID, &n.Name, &n.Type, &n.Host, &n.Port,
		&n.UsernameCipher, &n.PasswordCipher, &n.Region, &n.Remark, &n.Enabled,
		&n.LastProbeAt, &n.LastProbeResult,
		&n.CreatedAt, &n.UpdatedAt, &n.Source, &n.TunnelID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &n, nil
}

// mapProxyNodeDup 把 (workspace_id, name) 唯一索引冲突翻成 ErrDuplicate。
func mapProxyNodeDup(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrDuplicate
	}
	return err
}

func (r *proxyNodeRepo) Create(ctx context.Context, n *ProxyNode) (*ProxyNode, error) {
	if err := ensureCipher(n.UsernameCipher, "代理用户名"); err != nil {
		return nil, err
	}
	if err := ensureCipher(n.PasswordCipher, "代理密码"); err != nil {
		return nil, err
	}
	// 来源默认手工录入；隧道出口必须指向一条隧道记录（唯一的写入方是代理型节点的接入流程）。
	source := n.Source
	if source == "" {
		source = ProxyNodeSourceManual
	}
	if source != ProxyNodeSourceManual && source != ProxyNodeSourceTunnel {
		return nil, fmt.Errorf("代理节点来源 %q 无效：只能是 manual 或 tunnel", source)
	}
	if source == ProxyNodeSourceTunnel && n.TunnelID <= 0 {
		return nil, errors.New("隧道出口必须指向一条隧道记录（tunnel_id）")
	}
	var tunnelID *int64
	if n.TunnelID > 0 {
		tunnelID = &n.TunnelID
	}
	row := r.r.pool.QueryRow(ctx, `
INSERT INTO proxy_nodes (workspace_id, name, type, host, port,
                         username_cipher, password_cipher, region, remark, enabled,
                         source, tunnel_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
RETURNING `+proxyNodeReturning,
		n.WorkspaceID, n.Name, n.Type, n.Host, n.Port,
		n.UsernameCipher, n.PasswordCipher, n.Region, n.Remark, n.Enabled,
		source, tunnelID)
	out, err := scanProxyNode(row)
	if err != nil {
		return nil, mapProxyNodeDup(err)
	}
	return out, nil
}

func (r *proxyNodeRepo) Get(ctx context.Context, workspaceID string, id int64) (*ProxyNode, error) {
	return scanProxyNode(r.r.pool.QueryRow(ctx, `
SELECT `+proxyNodeColumns+` FROM proxy_nodes n
WHERE n.id = $1 AND n.workspace_id = $2`, id, workspaceID))
}

func (r *proxyNodeRepo) Update(ctx context.Context, workspaceID string, id int64, n *ProxyNode) (*ProxyNode, error) {
	if err := ensureCipher(n.UsernameCipher, "代理用户名"); err != nil {
		return nil, err
	}
	if err := ensureCipher(n.PasswordCipher, "代理密码"); err != nil {
		return nil, err
	}
	// 密文 nil = 凭据不变（service 层已把原密文读出并回填），用 coalesce 落库。
	row := r.r.pool.QueryRow(ctx, `
UPDATE proxy_nodes n SET name = $3, type = $4, host = $5, port = $6,
       username_cipher = coalesce($7, n.username_cipher),
       password_cipher = coalesce($8, n.password_cipher),
       region = $9, remark = $10, enabled = $11, updated_at = now()
WHERE n.id = $1 AND n.workspace_id = $2
RETURNING `+proxyNodeReturning,
		id, workspaceID, n.Name, n.Type, n.Host, n.Port,
		n.UsernameCipher, n.PasswordCipher, n.Region, n.Remark, n.Enabled)
	out, err := scanProxyNode(row)
	if err != nil {
		return nil, mapProxyNodeDup(err)
	}
	return out, nil
}

func (r *proxyNodeRepo) Delete(ctx context.Context, workspaceID string, id int64) error {
	tag, err := r.r.pool.Exec(ctx,
		`DELETE FROM proxy_nodes WHERE id = $1 AND workspace_id = $2`, id, workspaceID)
	if err != nil {
		return fmt.Errorf("删除代理节点: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *proxyNodeRepo) List(ctx context.Context, workspaceID string, page, pageSize int) ([]*ProxyNode, int64, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 10
	}
	var total int64
	if err := r.r.pool.QueryRow(ctx,
		`SELECT count(*) FROM proxy_nodes WHERE workspace_id = $1`, workspaceID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("统计代理节点: %w", err)
	}
	rows, err := r.r.pool.Query(ctx, `
SELECT `+proxyNodeColumns+` FROM proxy_nodes n
WHERE n.workspace_id = $1
ORDER BY n.id DESC
LIMIT $2 OFFSET $3`, workspaceID, pageSize, (page-1)*pageSize)
	if err != nil {
		return nil, 0, fmt.Errorf("查询代理节点列表: %w", err)
	}
	defer rows.Close()

	out := make([]*ProxyNode, 0, pageSize)
	for rows.Next() {
		n, err := scanProxyNode(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, n)
	}
	return out, total, rows.Err()
}

func (r *proxyNodeRepo) ListEnabled(ctx context.Context, workspaceID string) ([]*ProxyNode, error) {
	rows, err := r.r.pool.Query(ctx, `
SELECT `+proxyNodeColumns+` FROM proxy_nodes n
WHERE n.workspace_id = $1 AND n.enabled
ORDER BY n.id`, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("查询启用代理节点: %w", err)
	}
	defer rows.Close()

	out := make([]*ProxyNode, 0, 8)
	for rows.Next() {
		n, err := scanProxyNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (r *proxyNodeRepo) ListByIDs(ctx context.Context, ids []int64) ([]*ProxyNode, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	if len(ids) > 100 {
		return nil, fmt.Errorf("出口解析一次最多引用 100 个节点，实际 %d", len(ids))
	}
	rows, err := r.r.pool.Query(ctx, `
SELECT `+proxyNodeColumns+` FROM proxy_nodes n
WHERE n.id = ANY($1)
ORDER BY n.id`, ids)
	if err != nil {
		return nil, fmt.Errorf("按 id 查询代理节点: %w", err)
	}
	defer rows.Close()

	out := make([]*ProxyNode, 0, len(ids))
	for rows.Next() {
		n, err := scanProxyNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (r *proxyNodeRepo) SetProbeResult(ctx context.Context, workspaceID string, id int64, result json.RawMessage, at time.Time) error {
	tag, err := r.r.pool.Exec(ctx, `
UPDATE proxy_nodes SET last_probe_result = $3::jsonb, last_probe_at = $4, updated_at = now()
WHERE id = $1 AND workspace_id = $2`, id, workspaceID, string(result), at)
	if err != nil {
		return fmt.Errorf("写探活结果: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

package repo

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// 域名历史解析记录：某主机曾经解析到哪个 IP，以及该解析被观测到的首见/末见。
//
// 数据来自免 key 被动 DNS 源（AlienVault OTX passive_dns 等），由每日被动发现
// （service/discovery_service.go）与子域采集任务（service/dns_history_ingest.go）
// 写入。挂 CDN 之前的 A 记录是 CDN 源站发现（internal/recon/cdnorigin）的首选
// 证据——这份此前已在拉取却只取了主机名。
//
// 表由 docs/sql/migration_dns_history.sql 建档；这里是运行期兜底
// （CREATE TABLE / INDEX IF NOT EXISTS 幂等），老库跑一次新代码也能用。

var dnsHistorySchemaOnce sync.Once

const dnsHistorySchemaSQL = `CREATE TABLE IF NOT EXISTS dns_history (
    id          bigserial   PRIMARY KEY,
    project_id  bigint      NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    host        text        NOT NULL,
    ip          text        NOT NULL,
    first_seen  timestamptz,
    last_seen   timestamptz,
    source      text        NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, host, ip, source)
);
CREATE INDEX IF NOT EXISTS dns_history_project_host_idx ON dns_history (project_id, host);
CREATE INDEX IF NOT EXISTS dns_history_project_ip_idx ON dns_history (project_id, ip);`

// ensureDNSHistorySchema 保证历史解析表存在。进程内只跑一次；
// 失败时清掉 once 标记让下次调用重试。
func (a *AssetRepo) ensureDNSHistorySchema(ctx context.Context) error {
	var err error
	dnsHistorySchemaOnce.Do(func() {
		_, err = a.r.pool.Exec(ctx, dnsHistorySchemaSQL)
		if err != nil {
			dnsHistorySchemaOnce = sync.Once{}
		}
	})
	return err
}

// DNSHistory 一行历史解析记录。
type DNSHistory struct {
	ID        int64      `json:"id"`
	ProjectID int64      `json:"project_id"`
	Host      string     `json:"host"`
	IP        string     `json:"ip"`
	FirstSeen *time.Time `json:"first_seen,omitempty"`
	LastSeen  *time.Time `json:"last_seen,omitempty"`
	Source    string     `json:"source"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// DNSHistoryInput 写入输入。FirstSeen/LastSeen 为 nil 或零值表示源未提供。
type DNSHistoryInput struct {
	Host      string
	IP        string
	Source    string
	FirstSeen *time.Time
	LastSeen  *time.Time
}

// dnsHistoryBatchCap 单次写入的记录上限（防大站一轮发现把批次撑爆）。
const dnsHistoryBatchCap = 2000

const dnsHistoryUpsertSQL = `INSERT INTO dns_history (project_id, host, ip, first_seen, last_seen, source)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (project_id, host, ip, source) DO UPDATE SET
  first_seen = CASE
      WHEN EXCLUDED.first_seen IS NULL THEN dns_history.first_seen
      WHEN dns_history.first_seen IS NULL THEN EXCLUDED.first_seen
      ELSE LEAST(dns_history.first_seen, EXCLUDED.first_seen) END,
  last_seen = CASE
      WHEN EXCLUDED.last_seen IS NULL THEN dns_history.last_seen
      WHEN dns_history.last_seen IS NULL THEN EXCLUDED.last_seen
      ELSE GREATEST(dns_history.last_seen, EXCLUDED.last_seen) END,
  updated_at = now()`

// normalizeDNSHost 归一主机名：小写、去尾点与空白。
func normalizeDNSHost(raw string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
}

// dnsHistoryNullableTime 零值/nil → NULL（源未提供，不拿零值当 0001 年）。
func dnsHistoryNullableTime(t *time.Time) *time.Time {
	if t == nil || t.IsZero() {
		return nil
	}
	utc := t.UTC()
	return &utc
}

// UpsertDNSHistory 批量写入历史解析记录：同 (项目, 主机, IP, 源) 已存在时
// 合并观测窗口（首见取最早、末见取最晚）。非法主机/IP、批内重复静默跳过。
// 返回实际写入（插入或更新）的行数。
func (a *AssetRepo) UpsertDNSHistory(ctx context.Context, projectID int64, recs []DNSHistoryInput) (int, error) {
	if a == nil || a.r == nil {
		return 0, errUninitialized()
	}
	if projectID <= 0 {
		return 0, fmt.Errorf("dns_history: project_id 必填")
	}
	if len(recs) == 0 {
		return 0, nil
	}
	if err := a.ensureDNSHistorySchema(ctx); err != nil {
		return 0, fmt.Errorf("dns_history: 建表失败: %w", err)
	}
	if len(recs) > dnsHistoryBatchCap {
		recs = recs[:dnsHistoryBatchCap]
	}

	batch := &pgx.Batch{}
	seen := make(map[string]struct{}, len(recs))
	for _, r := range recs {
		host := normalizeDNSHost(r.Host)
		ip := strings.TrimSpace(r.IP)
		if host == "" || net.ParseIP(ip) == nil {
			continue
		}
		source := strings.TrimSpace(r.Source)
		key := host + "\x00" + ip + "\x00" + source
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		batch.Queue(dnsHistoryUpsertSQL, projectID, host, ip,
			dnsHistoryNullableTime(r.FirstSeen), dnsHistoryNullableTime(r.LastSeen), source)
	}
	if batch.Len() == 0 {
		return 0, nil
	}
	br := a.r.pool.SendBatch(ctx, batch)
	defer br.Close()
	for i := 0; i < batch.Len(); i++ {
		if _, err := br.Exec(); err != nil {
			return i, fmt.Errorf("dns_history: 写入失败: %w", err)
		}
	}
	return batch.Len(), nil
}

// ListDNSHistory 某主机在某项目内的历史解析（按末见新→旧）。
func (a *AssetRepo) ListDNSHistory(ctx context.Context, projectID int64, host string, limit int) ([]*DNSHistory, error) {
	if a == nil || a.r == nil {
		return nil, errUninitialized()
	}
	host = normalizeDNSHost(host)
	if host == "" {
		return nil, nil
	}
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	if err := a.ensureDNSHistorySchema(ctx); err != nil {
		return nil, fmt.Errorf("dns_history: 建表失败: %w", err)
	}
	// 主域查询返回其全部子域的历史解析（站点/域名视图按域看）：
	// host = 查询值，或以「.查询值」结尾。不用 LIKE——查询值来自外部数据，
	// %/_ 在 LIKE 里有通配符语义；right() 等值比较没有这层歧义。
	rows, err := a.r.pool.Query(ctx, `SELECT id, project_id, host, ip, first_seen, last_seen, source, updated_at
		FROM dns_history WHERE project_id = $1 AND (host = $2 OR right(host, char_length($2) + 1) = '.' || $2)
		ORDER BY last_seen DESC NULLS LAST, id DESC LIMIT $3`, projectID, host, limit)
	if err != nil {
		return nil, fmt.Errorf("dns_history: 查询失败: %w", err)
	}
	return scanDNSHistoryRows(rows)
}

// ListDNSHistoryByIP 某 IP 在某项目内服务过的主机（按末见新→旧）。
func (a *AssetRepo) ListDNSHistoryByIP(ctx context.Context, projectID int64, ip string, limit int) ([]*DNSHistory, error) {
	if a == nil || a.r == nil {
		return nil, errUninitialized()
	}
	ip = strings.TrimSpace(ip)
	if net.ParseIP(ip) == nil {
		return nil, nil
	}
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	if err := a.ensureDNSHistorySchema(ctx); err != nil {
		return nil, fmt.Errorf("dns_history: 建表失败: %w", err)
	}
	rows, err := a.r.pool.Query(ctx, `SELECT id, project_id, host, ip, first_seen, last_seen, source, updated_at
		FROM dns_history WHERE project_id = $1 AND ip = $2
		ORDER BY last_seen DESC NULLS LAST, id DESC LIMIT $3`, projectID, ip, limit)
	if err != nil {
		return nil, fmt.Errorf("dns_history: 查询失败: %w", err)
	}
	return scanDNSHistoryRows(rows)
}

func scanDNSHistoryRows(rows pgx.Rows) ([]*DNSHistory, error) {
	defer rows.Close()
	var out []*DNSHistory
	for rows.Next() {
		var h DNSHistory
		if err := rows.Scan(&h.ID, &h.ProjectID, &h.Host, &h.IP, &h.FirstSeen, &h.LastSeen, &h.Source, &h.UpdatedAt); err != nil {
			return nil, fmt.Errorf("dns_history: 解析失败: %w", err)
		}
		out = append(out, &h)
	}
	return out, rows.Err()
}

// DNSHistoryInputFromMap 从非结构化数据（scan_results.data 里的数组元素，
// worker 上传的历史记录）解析一条写入输入。时间接受 RFC3339 字符串；
// 主机或 IP 非法返回 false。
func DNSHistoryInputFromMap(m map[string]any) (DNSHistoryInput, bool) {
	if m == nil {
		return DNSHistoryInput{}, false
	}
	str := func(k string) string {
		v, _ := m[k].(string)
		return strings.TrimSpace(v)
	}
	host, ip := str("host"), str("ip")
	if normalizeDNSHost(host) == "" || net.ParseIP(ip) == nil {
		return DNSHistoryInput{}, false
	}
	in := DNSHistoryInput{Host: host, IP: ip, Source: str("source")}
	in.FirstSeen = dnsHistoryTimeFromAny(m["first_seen"])
	in.LastSeen = dnsHistoryTimeFromAny(m["last_seen"])
	return in, true
}

// dnsHistoryTimeFromAny 解析时间字段：RFC3339 字符串或 time.Time；
// 空值、零值与不识别的形态返回 nil（不猜）。
func dnsHistoryTimeFromAny(v any) *time.Time {
	var s string
	switch t := v.(type) {
	case string:
		s = strings.TrimSpace(t)
	case time.Time:
		return dnsHistoryNullableTime(&t)
	default:
		return nil
	}
	if s == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05", "2006-01-02"} {
		if parsed, err := time.Parse(layout, s); err == nil {
			return dnsHistoryNullableTime(&parsed)
		}
	}
	return nil
}

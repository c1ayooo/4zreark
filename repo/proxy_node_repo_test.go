package repo

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/secretbox"
)

// 代理节点池仓储的带库验证（打真实 PG，缺 ZRE_PG_PASSWORD 跳过，风格照
// project_group_repo_test.go）。除 CRUD 主链路外，专门压四条线：
//   - 凭据只存密文：明文在仓储写路径被 ensureCipher 拒绝（硬规则 6 的最后一道闸）；
//   - secretbox 信封串以 bytea 往返不失真；
//   - (workspace_id, name) 唯一性只在同工作区内生效；
//   - 跨工作区读写一律 ErrNotFound（AGENTS.md 硬规则 7 的工作区版）。
func TestProxyNodeRepoCRUD(t *testing.T) {
	if os.Getenv("ZRE_PG_PASSWORD") == "" {
		t.Skip("跳过：未设置 ZRE_PG_PASSWORD")
	}
	cfg := config.LoadConfig("../config/config.yaml")
	r, err := Open(context.Background(), &cfg.Postgres)
	if err != nil {
		t.Fatalf("连接 PG 失败: %v", err)
	}
	t.Cleanup(r.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	nodes := r.ProxyNodes()
	ws := "000000000000000000000000"
	ws2 := "111111111111111111111111"
	marker := "pnode-crud-" + time.Now().Format("01021504.000000000")

	cleanup := func() {
		_, _ = r.pool.Exec(ctx, `DELETE FROM proxy_nodes WHERE name LIKE $1`, marker+"%")
	}
	cleanup()
	t.Cleanup(cleanup)

	mkCipher := func(plain string) []byte {
		t.Helper()
		if !secretbox.HasKey() {
			t.Skip("跳过：未配置 ZRE_SECRET_KEY，无法构造合法密文")
		}
		enc, err := secretbox.EncryptText(plain)
		if err != nil {
			t.Fatalf("加密失败: %v", err)
		}
		return []byte(enc)
	}

	// ---- 明文红线：不带信封前缀的凭据拒绝入库 ----
	_, err = nodes.Create(ctx, &ProxyNode{
		WorkspaceID: ws, Name: marker + "-明文", Type: "http", Host: "203.0.113.9", Port: 8080,
		UsernameCipher: []byte("plaintext-user"),
	})
	if err == nil || !strings.Contains(err.Error(), "拒绝入库") {
		t.Fatalf("明文凭据应被仓储拒绝，实际 %v", err)
	}
	// 表里确实没有这条。
	var n int64
	_ = r.pool.QueryRow(ctx, `SELECT count(*) FROM proxy_nodes WHERE name = $1`, marker+"-明文").Scan(&n)
	if n != 0 {
		t.Fatalf("明文凭据不应落库")
	}

	// ---- Create + Get：密文以 bytea 往返不失真 ----
	uC, pC := mkCipher("pool-user"), mkCipher("pool-pass")
	n1, err := nodes.Create(ctx, &ProxyNode{
		WorkspaceID: ws, Name: marker + "-甲", Type: "socks5", Host: "203.0.113.9", Port: 1080,
		UsernameCipher: uC, PasswordCipher: pC, Region: "测试区", Remark: "第一条", Enabled: true,
	})
	if err != nil {
		t.Fatalf("Create 失败: %v", err)
	}
	if n1.ID <= 0 || n1.Type != "socks5" || n1.Port != 1080 || n1.WorkspaceID != ws {
		t.Fatalf("Create 返回值不符: %+v", n1)
	}
	if string(n1.UsernameCipher) != string(uC) || string(n1.PasswordCipher) != string(pC) {
		t.Fatalf("密文往返失真")
	}
	got, err := nodes.Get(ctx, ws, n1.ID)
	if err != nil {
		t.Fatalf("Get 失败: %v", err)
	}
	if got.Name != n1.Name || string(got.UsernameCipher) != string(uC) || got.Region != "测试区" {
		t.Fatalf("Get 回读不一致: %+v", got)
	}

	// ---- 同工作区同名 → ErrDuplicate；不同工作区同名 → 放行 ----
	if _, err := nodes.Create(ctx, &ProxyNode{
		WorkspaceID: ws, Name: marker + "-甲", Type: "http", Host: "203.0.113.10", Port: 8080,
	}); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("同工作区同名应 ErrDuplicate，实际 %v", err)
	}
	n1ws2, err := nodes.Create(ctx, &ProxyNode{
		WorkspaceID: ws2, Name: marker + "-甲", Type: "http", Host: "203.0.113.10", Port: 8080,
	})
	if err != nil {
		t.Fatalf("不同工作区同名不应冲突: %v", err)
	}
	t.Cleanup(func() { _, _ = r.pool.Exec(ctx, `DELETE FROM proxy_nodes WHERE id = $1`, n1ws2.ID) })

	// ---- Update：nil 密文保留原值（凭据留空 = 不变的仓储基础）----
	upd, err := nodes.Update(ctx, ws, n1.ID, &ProxyNode{
		Name: marker + "-乙", Type: "http", Host: "203.0.113.11", Port: 3128,
		Region: "改名区", Remark: "已更新", Enabled: false,
	})
	if err != nil {
		t.Fatalf("Update 失败: %v", err)
	}
	if upd.Host != "203.0.113.11" || upd.Enabled {
		t.Fatalf("Update 返回值不符: %+v", upd)
	}
	if string(upd.UsernameCipher) != string(uC) || string(upd.PasswordCipher) != string(pC) {
		t.Fatalf("nil 密文应保留原值")
	}
	// 显式更新密码密文生效。
	pC2 := mkCipher("pool-pass-2")
	upd2, err := nodes.Update(ctx, ws, n1.ID, &ProxyNode{
		Name: marker + "-乙", Type: "http", Host: "203.0.113.11", Port: 3128,
		PasswordCipher: pC2, Enabled: true,
	})
	if err != nil || string(upd2.PasswordCipher) != string(pC2) {
		t.Fatalf("显式密码密文应生效: %v", err)
	}
	// 空 bytea = 显式清除凭据（service 层「凭据留空串」语义的仓储基础）；
	// nil = 保留。两者不能混淆。
	upd3, err := nodes.Update(ctx, ws, n1.ID, &ProxyNode{
		Name: marker + "-乙", Type: "http", Host: "203.0.113.11", Port: 3128,
		UsernameCipher: []byte{}, PasswordCipher: pC2, Enabled: true,
	})
	if err != nil {
		t.Fatalf("清除用户名 Update 失败: %v", err)
	}
	if len(upd3.UsernameCipher) != 0 || string(upd3.PasswordCipher) != string(pC2) {
		t.Fatalf("空 bytea 应清除用户名、密码应保留: u=%d p=%d", len(upd3.UsernameCipher), len(upd3.PasswordCipher))
	}

	// ---- 探活结论 ----
	res := json.RawMessage(`{"ok":true,"tcp_ms":12,"exit_ip":"203.0.113.77"}`)
	at := time.Now()
	if err := nodes.SetProbeResult(ctx, ws, n1.ID, res, at); err != nil {
		t.Fatalf("SetProbeResult 失败: %v", err)
	}
	got2, _ := nodes.Get(ctx, ws, n1.ID)
	if got2.LastProbeAt == nil || !strings.Contains(string(got2.LastProbeResult), "203.0.113.77") {
		t.Fatalf("探活结论未落库: %+v", got2.LastProbeResult)
	}
	if err := nodes.SetProbeResult(ctx, ws2, n1.ID, res, at); !errors.Is(err, ErrNotFound) {
		t.Fatalf("跨工作区写探活结论应 ErrNotFound，实际 %v", err)
	}

	// ---- List / ListEnabled / ListByIDs ----
	items, total, err := nodes.List(ctx, ws, 1, 10)
	if err != nil {
		t.Fatalf("List 失败: %v", err)
	}
	found := false
	for _, it := range items {
		if it.ID == n1.ID {
			found = true
		}
		if it.WorkspaceID != ws {
			t.Fatalf("List 混入其它工作区的节点: %+v", it)
		}
	}
	if !found {
		t.Fatalf("List 未包含新建节点（共 %d 条）", total)
	}
	// ListEnabled 只回启用节点（ws 里此刻 n1 已重新启用、n1ws2 在另一工作区）。
	enabledList, err := nodes.ListEnabled(ctx, ws)
	if err != nil {
		t.Fatalf("ListEnabled 失败: %v", err)
	}
	for _, it := range enabledList {
		if !it.Enabled || it.WorkspaceID != ws {
			t.Fatalf("ListEnabled 应只回本工作区启用节点: %+v", it)
		}
	}
	// ListByIDs 系统级口径：禁用节点也回（策略校验要判断 id 存在），跨工作区可查。
	byIDs, err := nodes.ListByIDs(ctx, []int64{n1.ID, n1ws2.ID})
	if err != nil {
		t.Fatalf("ListByIDs 失败: %v", err)
	}
	if len(byIDs) != 2 {
		t.Fatalf("ListByIDs 应命中两条（含跨工作区，系统级策略引用）: %d", len(byIDs))
	}
	if empty, err := nodes.ListByIDs(ctx, nil); err != nil || len(empty) != 0 {
		t.Fatalf("空 ids 应返回空切片: %v %v", empty, err)
	}

	// ---- 跨工作区读/改/删一律 ErrNotFound ----
	if _, err := nodes.Get(ctx, ws2, n1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("跨工作区 Get 应 ErrNotFound，实际 %v", err)
	}
	if _, err := nodes.Update(ctx, ws2, n1.ID, &ProxyNode{Name: marker + "-劫持", Type: "http", Host: "1.2.3.4", Port: 80}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("跨工作区 Update 应 ErrNotFound，实际 %v", err)
	}
	if err := nodes.Delete(ctx, ws2, n1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("跨工作区 Delete 应 ErrNotFound，实际 %v", err)
	}
	if _, err := nodes.Get(ctx, ws, n1.ID); err != nil {
		t.Fatalf("跨工作区写失败后节点应完好: %v", err)
	}

	// ---- 删除 ----
	if err := nodes.Delete(ctx, ws, n1.ID); err != nil {
		t.Fatalf("Delete 失败: %v", err)
	}
	if _, err := nodes.Get(ctx, ws, n1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("删除后 Get 应 ErrNotFound，实际 %v", err)
	}
}

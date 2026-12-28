package creds

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// TOFU 语义：首次记录、后续强校验、mismatch 拒绝、overwrite 显式替换。
// 台账与 pier/deploy 的部署拨号共用（同一份 data/ssh_known_hosts.json）。
func TestSSHHostKeyCallbackTOFU(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ZRE_DATA_DIR", dir)

	key1, err := GenerateTestHostKey()
	if err != nil {
		t.Fatal(err)
	}
	key2, err := GenerateTestHostKey()
	if err != nil {
		t.Fatal(err)
	}
	addr := fakeAddr("10.0.0.9:22")

	// 首次连接：TOFU 记录，通过
	cb, _, err := SSHHostKeyCallback("node1", 22, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := cb("node1:22", addr, key1); err != nil {
		t.Fatalf("首次连接应记录并放行: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ssh_known_hosts.json")); err != nil {
		t.Fatalf("known-hosts 文件应落盘: %v", err)
	}

	// 同指纹：放行
	if err := cb("node1:22", addr, key1); err != nil {
		t.Fatalf("同指纹应放行: %v", err)
	}

	// 换指纹：拒绝（中间人/重装）
	if err := cb("node1:22", addr, key2); err == nil {
		t.Fatalf("指纹不匹配应拒绝")
	} else if !strings.Contains(err.Error(), "指纹不匹配") {
		t.Fatalf("错误信息应说明指纹不匹配: %v", err)
	}
	// 台账只在该主机条目（平铺格式，pier 原生）
	entries := readLedgerEntries(t, dir)
	if len(entries) != 1 {
		t.Fatalf("台账应只有 node1 一条: %v", entries)
	}

	// overwrite：显式替换后新指纹放行
	cb2, _, err := SSHHostKeyCallback("node1", 22, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := cb2("node1:22", addr, key2); err != nil {
		t.Fatalf("overwrite 后应放行新指纹: %v", err)
	}
	// 替换后旧指纹反而不匹配
	cb3, _, _ := SSHHostKeyCallback("node1", 22, false)
	if err := cb3("node1:22", addr, key1); err == nil {
		t.Fatalf("替换后旧指纹应拒绝")
	}
}

// 复现：本包旧版的包裹格式 {"entries":{...}} 在首次打开时一次性摊平迁移，
// 已有指纹不丢；新写入一律是 pier 的平铺格式。
func TestLedgerMigratesWrappedKnownHosts(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ZRE_DATA_DIR", dir)
	path := filepath.Join(dir, "ssh_known_hosts.json")

	key, err := GenerateTestHostKey()
	if err != nil {
		t.Fatal(err)
	}
	fp := ssh.FingerprintSHA256(key)
	legacy, err := json.MarshalIndent(map[string]map[string]string{
		"entries": {"10.0.0.9:22": fp},
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}

	ledger, err := OpenHostLedger()
	if err != nil {
		t.Fatalf("旧格式台账应迁移成功: %v", err)
	}
	if got := ledger.lookup("10.0.0.9:22"); got != fp {
		t.Fatalf("迁移后指纹应保留，得到 %q 想要 %q", got, fp)
	}
	// 文件已是平铺格式：直接作为 map 解析
	entries := readLedgerEntries(t, dir)
	if entries["10.0.0.9:22"] != fp {
		t.Fatalf("迁移后文件应是平铺格式: %v", entries)
	}

	// 迁移是幂等的：再次打开不再改写
	cb, _, err := SSHHostKeyCallback("node2", 22, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := cb("node2:22", fakeAddr("10.0.0.10:22"), key); err != nil {
		t.Fatal(err)
	}
	if entries = readLedgerEntries(t, dir); len(entries) != 2 {
		t.Fatalf("第二条记录应与第一条并列: %v", entries)
	}
}

// readLedgerEntries 读平铺台账文件，格式不对直接判失败。
func readLedgerEntries(t *testing.T, dir string) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "ssh_known_hosts.json"))
	if err != nil {
		t.Fatalf("读台账失败: %v", err)
	}
	var entries map[string]string
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatalf("台账应是平铺格式: %v\n%s", err, raw)
	}
	return entries
}

type fakeAddr string

func (f fakeAddr) Network() string { return "tcp" }
func (f fakeAddr) String() string  { return string(f) }

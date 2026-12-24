package repo

import "testing"

// aliasDiff 是 ReplaceAliases 的核心（可离线测的纯函数）：
// 新增缺的、删除多余的非 source_key 行；source_key（原 unique_key）永不删，
// 否则老数据在归并后就再也无法按源键找回了。
func TestAliasDiffAddAndDelete(t *testing.T) {
	existing := []IntelAlias{
		{IDType: "source_key", IDValue: "threatbook:abc"},
		{IDType: "cve", IDValue: "CVE-2026-1234"},
		{IDType: "ghsa", IDValue: "GHSA-xxxx"},
	}
	incoming := []IntelAlias{
		{IDType: "cve", IDValue: "CVE-2026-1234"},
		{IDType: "cnvd", IDValue: "CNVD-2026-99999"},
	}
	toAdd, toDelete := aliasDiff(existing, incoming)

	if len(toAdd) != 1 || toAdd[0].IDType != "cnvd" || toAdd[0].IDValue != "CNVD-2026-99999" {
		t.Fatalf("应只新增 cnvd 一条: %+v", toAdd)
	}
	if len(toDelete) != 1 || toDelete[0].IDType != "ghsa" {
		t.Fatalf("应只删除 ghsa 一条: %+v", toDelete)
	}
}

// source_key 永不进入删除集，哪怕传入列表里没有它；其余多余别名正常进入删除集。
func TestAliasDiffKeepsSourceKey(t *testing.T) {
	existing := []IntelAlias{
		{IDType: "source_key", IDValue: "threatbook:abc"},
		{IDType: "cve", IDValue: "CVE-2026-1234"},
	}
	toAdd, toDelete := aliasDiff(existing, []IntelAlias{{IDType: "qvd", IDValue: "QVD-1"}})
	if len(toAdd) != 1 || toAdd[0].IDType != "qvd" {
		t.Fatalf("应新增 qvd: add=%v", toAdd)
	}
	if len(toDelete) != 1 || toDelete[0].IDType != "cve" {
		t.Fatalf("删除集应只含 cve、绝不含 source_key: del=%v", toDelete)
	}
}

// 完全一致时差量为空（ReplaceAliases 据此跳过事务）。
func TestAliasDiffNoop(t *testing.T) {
	both := []IntelAlias{{IDType: "cve", IDValue: "CVE-1"}, {IDType: "ghsa", IDValue: "GHSA-1"}}
	toAdd, toDelete := aliasDiff(both, []IntelAlias{
		{IDType: "ghsa", IDValue: "GHSA-1"},
		{IDType: "cve", IDValue: "CVE-1"},
	})
	if len(toAdd) != 0 || len(toDelete) != 0 {
		t.Fatalf("相同集合差量应为空: add=%v del=%v", toAdd, toDelete)
	}
}

// 空传入 = 清空全部非 source_key 行（归并回退/修正场景）。
func TestAliasDiffEmptyIncoming(t *testing.T) {
	existing := []IntelAlias{
		{IDType: "source_key", IDValue: "k"},
		{IDType: "cve", IDValue: "CVE-1"},
	}
	toAdd, toDelete := aliasDiff(existing, nil)
	if len(toAdd) != 0 || len(toDelete) != 1 || toDelete[0].IDType != "cve" {
		t.Fatalf("空传入应只删非 source_key: add=%v del=%v", toAdd, toDelete)
	}
}

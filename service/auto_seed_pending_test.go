package service

import (
	"reflect"
	"testing"

	"github.com/c1ayooo/4zreark/repo"
)

func TestAutoSeedSameRootCandidateIDs(t *testing.T) {
	seeds := []*repo.Seed{
		{Kind: "domain", Value: "example.com", Enabled: true},
		{Kind: "domain", Value: "other.com", Enabled: false}, // 禁用的种子不自动扩种
		{Kind: "company", Value: "example.com", Enabled: true},
	}
	candidates := []repo.AssetCandidate{
		{ID: 1, Kind: "domain", Value: "api.example.com"},
		{ID: 2, Kind: "domain", Value: "deep.sub.example.com"},
		{ID: 3, Kind: "domain", Value: "example.com"}, // 根域已经是种子
		{ID: 4, Kind: "domain", Value: "evil-example.com"},
		{ID: 5, Kind: "domain", Value: "*.wild.example.com"}, // 通配符形态归一为 wild.example.com 后照常自动入种
		{ID: 6, Kind: "domain", Value: "foo.other.com"},
		{ID: 7, Kind: "cidr", Value: "10.0.0.0/24"},
	}
	got := autoSeedSameRootCandidateIDs(candidates, seeds)
	want := []int64{1, 2, 5}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("自动入种候选 IDs = %v，期望 %v", got, want)
	}
	if got := autoSeedSameRootCandidateIDs(candidates, nil); len(got) != 0 {
		t.Fatalf("没有域名种子不应自动入种：%v", got)
	}
}

func TestWildcardCandidateNormalizedToBaseHost(t *testing.T) {
	cases := map[string]string{
		"*.foo.meituan.com":  "foo.meituan.com",
		" *.Api.Meituan.com": "api.meituan.com",
		"*.meituan.com":      "meituan.com",
	}
	for in, want := range cases {
		if got := normalizeDiscoverDomain(in); got != want {
			t.Errorf("normalizeDiscoverDomain(%q) = %q，期望 %q", in, got, want)
		}
	}
	seeds := []*repo.Seed{{ID: 1, Kind: "domain", Value: "meituan.com", Enabled: true}}
	candidates := []repo.AssetCandidate{
		{ID: 11, Kind: "domain", Value: "*.foo.meituan.com"},
		{ID: 12, Kind: "domain", Value: "foo.meituan.com"},
		{ID: 13, Kind: "domain", Value: "*.other.com"},
	}
	got := autoSeedSameRootCandidateIDs(candidates, seeds)
	want := []int64{11, 12}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("通配符同根候选自动入种 IDs = %v，期望 %v", got, want)
	}
}

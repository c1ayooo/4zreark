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
		{ID: 5, Kind: "domain", Value: "*.wild.example.com"}, // 交给 AcceptCandidates 拒绝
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

func TestIsWildcardCandidateValue(t *testing.T) {
	if !isWildcardCandidateValue("*.example.com") || !isWildcardCandidateValue(" *.api.example.com ") {
		t.Fatal("通配符形态候选应判真")
	}
	if isWildcardCandidateValue("api.example.com") {
		t.Fatal("普通域名不应判真")
	}
}

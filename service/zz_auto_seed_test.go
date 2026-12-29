package service

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/repo"
)

func TestAutoSeedCandidates(t *testing.T) {
	seeds := []*repo.Seed{{Kind: "domain", Value: "example.com"}}
	records := []repo.RawRecord{
		{Host: "API.example.com", Evidence: map[string]any{"subdomain": true}},
		{Host: "api.example.com", Evidence: map[string]any{"subdomain": true}},
		{Host: "other.org", Evidence: map[string]any{"subdomain": true}},
		{Host: "www.example.com", Evidence: map[string]any{"subdomain": false}},
		{Host: "example.com", Evidence: map[string]any{"subdomain": true}},
	}
	got := autoSeedCandidates(records, seeds)
	if len(got) != 1 || got[0] != "api.example.com" {
		t.Fatalf("自动入种子候选 = %v，期望仅 api.example.com", got)
	}
}

// 文件名以 zz_ 开头有意让带库用例在本包末尾运行：BackupServiceConfigMissing 要求先于任何 LoadConfig。
func TestPromoteSubdomainSeeds(t *testing.T) {
	if os.Getenv("ZRE_PG_PASSWORD") == "" {
		t.Skip("跳过：未设置 ZRE_PG_PASSWORD")
	}
	cfg := config.LoadConfig("../config/config.yaml")
	previous := repo.Default()
	r, err := repo.Open(context.Background(), &cfg.Postgres)
	if err != nil {
		t.Fatalf("连接 PG 失败: %v", err)
	}
	repo.SetDefaultForTest(r)
	t.Cleanup(func() {
		// 本包既有用例会复用前一个测试留下的打开仓储；先前为 nil 时也保留
		// 当前连接，不能恢复成 nil 让后续模型/备份用例失去数据层。
		if previous != nil {
			repo.SetDefaultForTest(previous)
			r.Close()
		}
	})
	assets := repo.NewAssetRepo()
	ctx := context.Background()
	code := "auto-seed-" + time.Now().Format("01021504.000000")
	project, err := assets.CreateProject(ctx, repo.ProjectInput{Code: code, Name: "自动入种子测试"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = assets.DeleteProject(context.Background(), project.ID, code)
		_, _ = repo.Default().Pool().Exec(context.Background(), `DELETE FROM app_settings WHERE key = $1`, autoSeedSettingKey(project.ID))
	})
	restore := SetWildcardResolveForTest(func(context.Context, string) (bool, error) { return false, nil })
	t.Cleanup(restore)
	if err := repo.Default().Seeds().CreateSeed(ctx, &repo.Seed{ProjectID: project.ID, Kind: "domain", Value: "example.com", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	records := []repo.RawRecord{
		{Host: "api.example.com", Evidence: map[string]any{"subdomain": true}},
		{Host: "other.org", Evidence: map[string]any{"subdomain": true}},
	}
	created, err := PromoteSubdomainSeeds(ctx, project.ID, records)
	if err != nil || created != 1 {
		t.Fatalf("自动入种子 created=%d err=%v，期望 1/nil", created, err)
	}
	created, err = PromoteSubdomainSeeds(ctx, project.ID, records)
	if err != nil || created != 0 {
		t.Fatalf("重复自动入种子应幂等：created=%d err=%v", created, err)
	}
	seeds, err := repo.Default().Seeds().ListSeeds(ctx, project.ID)
	if err != nil {
		t.Fatal(err)
	}
	var discovered *repo.Seed
	for _, seed := range seeds {
		if seed.Value == "api.example.com" {
			discovered = seed
		}
	}
	if discovered == nil || discovered.Capability["source"] != "discovered" {
		t.Fatalf("自动种子来源不符：%+v", discovered)
	}
	if err := SetAutoSeedEnabled(ctx, project.ID, false); err != nil {
		t.Fatal(err)
	}
	created, err = PromoteSubdomainSeeds(ctx, project.ID, []repo.RawRecord{{Host: "www.example.com", Evidence: map[string]any{"subdomain": true}}})
	if err != nil || created != 0 {
		t.Fatalf("开关关闭后仍创建种子：created=%d err=%v", created, err)
	}
	enabled, err := AutoSeedEnabled(ctx, project.ID)
	if err != nil || enabled {
		t.Fatalf("开关回读 enabled=%v err=%v，期望 false/nil", enabled, err)
	}
}

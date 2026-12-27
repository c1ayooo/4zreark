package vulnverify

// 自动验证服务白盒测试：真实 pocengine 引擎 + httptest 假目标（回环，不引真
// 网络）+ 内存台账 + 假回调，覆盖 scope 拦截 / miss / hit / 引擎失败 / 模板
// 路径解析 / severity 复核全路径。

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const verifyHitTemplate = `id: CVE-2099-0001
info:
  name: log4shell verify
  severity: critical
http:
  - path:
      - "{{BaseURL}}/acme"
    matchers:
      - type: word
        words:
          - "acme-marker"
        condition: and
`

// memJobStore 内存台账（EnqueueJob 永不入队去重，记录 FinishJob 调用）。
type memJobStore struct {
	mu         sync.Mutex
	finish     []string // status 顺序
	taskQueued []Task
}

func (m *memJobStore) EnqueueJob(ctx context.Context, task Task, recheckDays int) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.taskQueued = append(m.taskQueued, task)
	return true, nil
}

func (m *memJobStore) FinishJob(task Task, status, vulnID, errMsg string, templateIDs []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.finish = append(m.finish, status+"|"+vulnID)
	return nil
}

// captures 捕获 scope 校验与命中回调。
type captures struct {
	mu      sync.Mutex
	hits    []HitResult
	scooped []string
}

func newTestService(t *testing.T, cfg Config, cap *captures,
	scopeErr error, refs []TemplateRef, templatesRoot string) (*Service, *memJobStore) {
	t.Helper()
	store := &memJobStore{}
	svc := New(Options{
		Store:         store,
		Cfg:           func() Config { return cfg },
		TemplatesRoot: func() string { return templatesRoot },
		ScopeCheck: func(ctx context.Context, projectID, target string) error {
			cap.mu.Lock()
			cap.scooped = append(cap.scooped, projectID+"|"+target)
			cap.mu.Unlock()
			return scopeErr
		},
		Recall: func(ctx context.Context, projectID, product string) ([]TemplateRef, error) {
			return refs, nil
		},
		RecordHit: func(ctx context.Context, hit HitResult) (string, error) {
			cap.mu.Lock()
			cap.hits = append(cap.hits, hit)
			cap.mu.Unlock()
			return "vuln-123", nil
		},
	})
	return svc, store
}

// materializeRecall 模拟 Recall 侧物化：把模板内容写到 root 下的相对路径。
func materializeRecall(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
}

func newVerifyTarget(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/acme", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello acme-marker world"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestProcessScopeRejected(t *testing.T) {
	cap := &captures{}
	svc, store := newTestService(t, Config{}, cap, errors.New("目标不在 scope"), nil, "")
	svc.process(context.Background(), Task{ProjectID: "p1", Target: "http://x", Product: "shiro"})
	if len(store.finish) != 1 || !strings.HasPrefix(store.finish[0], "skipped_out_of_scope") {
		t.Fatalf("应标记出界跳过: %v", store.finish)
	}
	if len(cap.hits) != 0 {
		t.Fatalf("出界目标不应执行引擎")
	}
}

func TestProcessScopeCheckerNilFailsClosed(t *testing.T) {
	store := &memJobStore{}
	svc := New(Options{Store: store, Cfg: func() Config { return Config{} }})
	svc.process(context.Background(), Task{ProjectID: "p", Target: "http://x", Product: "y"})
	if len(store.finish) != 1 || !strings.HasPrefix(store.finish[0], "skipped_out_of_scope") {
		t.Fatalf("无 scope 校验器必须 fail-closed: %v", store.finish)
	}
}

func TestProcessNoRecallMiss(t *testing.T) {
	cap := &captures{}
	svc, store := newTestService(t, Config{}, cap, nil, nil, "")
	svc.process(context.Background(), Task{ProjectID: "p1", Target: "http://x", Product: "unknown-prod"})
	if len(store.finish) != 1 || store.finish[0] != "miss|" {
		t.Fatalf("无召回应标 miss: %v", store.finish)
	}
	if len(cap.hits) != 0 {
		t.Fatalf("无召回不应执行引擎")
	}
}

func TestProcessHitFlow(t *testing.T) {
	srv := newVerifyTarget(t)
	root := t.TempDir()
	// Recall 物化：模板真实存在于物化根下（resolveTemplatePaths os.Stat 检查）
	rel := "http/cves/2099/CVE-2099-0001.yaml"
	materializeRecall(t, root, rel, verifyHitTemplate)

	cap := &captures{}
	refs := []TemplateRef{{
		ID: "CVE-2099-0001", Path: rel, Severity: "critical",
		Description: "Apache Log4j RCE",
	}}
	svc, store := newTestService(t, Config{}, cap, nil, refs, root)
	svc.process(context.Background(), Task{ProjectID: "p1", Target: srv.URL, Product: "log4j"})

	if len(store.finish) != 1 || store.finish[0] != "hit|vuln-123" {
		t.Fatalf("应标 hit 且回填漏洞 id: %v", store.finish)
	}
	cap.mu.Lock()
	defer cap.mu.Unlock()
	if len(cap.hits) != 1 {
		t.Fatalf("命中回调应 1 次（单目标单模板），实得 %d", len(cap.hits))
	}
	hit := cap.hits[0]
	if hit.TemplateID != "CVE-2099-0001" || hit.Severity != "critical" || hit.Product != "log4j" {
		t.Fatalf("命中字段不符: %+v", hit)
	}
	if hit.TemplateDescription != "Apache Log4j RCE" || hit.TemplateSeverity != "critical" {
		t.Fatalf("模板库侧元数据应回填: %+v", hit)
	}
	if !strings.Contains(hit.MatchedAt, srv.URL) {
		t.Fatalf("matched-at 应为目标: %q", hit.MatchedAt)
	}
	if hit.Request == "" || hit.Response == "" {
		t.Fatalf("命中应附带请求/响应原文（提取链原料）: %q %q", hit.Request, hit.Response)
	}
	if !strings.Contains(hit.Command, "pocengine") || !strings.Contains(hit.Command, "CVE-2099-0001") {
		t.Fatalf("复现命令应含引擎与模板 id: %s", hit.Command)
	}
	if !strings.Contains(hit.RawOutput, "CVE-2099-0001") {
		t.Fatalf("RawOutput 应含引擎结果证据: %q", hit.RawOutput)
	}
}

// TestProcessProxyURLFuncReceivesTarget 出口代理按「本次任务的目标」解析：接缝拿到的是
// task.Target（供上层按目标 host 判旁路），每次任务恰调用一次，返回值作为引擎代理。
func TestProcessProxyURLFuncReceivesTarget(t *testing.T) {
	srv := newVerifyTarget(t)
	root := t.TempDir()
	rel := "http/cves/2099/CVE-2099-0001.yaml"
	materializeRecall(t, root, rel, verifyHitTemplate)
	refs := []TemplateRef{{ID: "CVE-2099-0001", Path: rel, Severity: "critical"}}

	var mu sync.Mutex
	var got []string
	store := &memJobStore{}
	svc := New(Options{
		Store:         store,
		Cfg:           func() Config { return Config{} },
		TemplatesRoot: func() string { return root },
		ScopeCheck:    func(context.Context, string, string) error { return nil },
		Recall:        func(context.Context, string, string) ([]TemplateRef, error) { return refs, nil },
		RecordHit:     func(context.Context, HitResult) (string, error) { return "vuln-123", nil },
		ProxyURLFunc: func(target string) string {
			mu.Lock()
			got = append(got, target)
			mu.Unlock()
			return "" // 直连：httptest 目标
		},
	})
	svc.process(context.Background(), Task{ProjectID: "p1", Target: srv.URL, Product: "log4j"})

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0] != srv.URL {
		t.Fatalf("ProxyURLFunc 应恰好以任务目标调用一次，得到 %v（目标 %s）", got, srv.URL)
	}
	if len(store.finish) != 1 || !strings.HasPrefix(store.finish[0], "hit|") {
		t.Fatalf("按目标解析出口后验证应照常命中: %v", store.finish)
	}
}

// TestProcessDenyListFiltered 黑名单模板不再验证：唯一召回被拉黑 → miss。
func TestProcessDenyListFiltered(t *testing.T) {
	srv := newVerifyTarget(t)
	root := t.TempDir()
	rel := "http/cves/2099/CVE-2099-0001.yaml"
	materializeRecall(t, root, rel, verifyHitTemplate)

	cap := &captures{}
	refs := []TemplateRef{{ID: "CVE-2099-0001", Path: rel, Severity: "critical"}}
	cfg := Config{DenyTemplateIDs: []string{"CVE-2099-0001"}}
	svc, store := newTestService(t, cfg, cap, nil, refs, root)
	svc.process(context.Background(), Task{ProjectID: "p1", Target: srv.URL, Product: "log4j"})
	if len(store.finish) != 1 || store.finish[0] != "miss|" {
		t.Fatalf("全被黑名单过滤应标 miss: %v", store.finish)
	}
}

func TestProcessRunFailure(t *testing.T) {
	srv := newVerifyTarget(t)
	root := t.TempDir()
	// 文件存在（路径解析通过）但内容非法（引擎加载/编译全失败）→ Run 报错 → failed
	rel := "http/broken/x.yaml"
	materializeRecall(t, root, rel, "::: not-yaml :: [")

	cap := &captures{}
	refs := []TemplateRef{{ID: "x", Path: rel, Severity: "high"}}
	svc, store := newTestService(t, Config{}, cap, nil, refs, root)
	svc.process(context.Background(), Task{ProjectID: "p", Target: srv.URL, Product: "y"})
	if len(store.finish) != 1 || !strings.HasPrefix(store.finish[0], "failed|") {
		t.Fatalf("引擎执行失败应标 failed: %v", store.finish)
	}
}

// TestProcessMissingTemplatesIsMiss 召回的模板文件全部缺失 → miss（模板目录未物化）。
func TestProcessMissingTemplatesIsMiss(t *testing.T) {
	srv := newVerifyTarget(t)
	cap := &captures{}
	refs := []TemplateRef{{ID: "gone", Path: "http/nowhere/gone.yaml", Severity: "high"}}
	svc, store := newTestService(t, Config{}, cap, nil, refs, t.TempDir())
	svc.process(context.Background(), Task{ProjectID: "p", Target: srv.URL, Product: "y"})
	if len(store.finish) != 1 || store.finish[0] != "miss|" {
		t.Fatalf("模板全缺失应标 miss: %v", store.finish)
	}
}

func TestProcessDisabled(t *testing.T) {
	cap := &captures{}
	svc, store := newTestService(t, Config{}, cap, nil, nil, "")
	svc.opts.Cfg = func() Config {
		return Config{Configured: true, Enabled: false}
	}
	svc.process(context.Background(), Task{ProjectID: "p", Target: "http://x", Product: "y"})
	if len(store.finish) != 1 || !strings.HasPrefix(store.finish[0], "skipped_disabled") {
		t.Fatalf("禁用时应跳过: %v", store.finish)
	}
}

// TestResolveTemplatePaths 多根按序解析、非 http 拒绝、缺失跳过
// （旧 -t 双目录语义的等价物）。
func TestResolveTemplatePaths(t *testing.T) {
	official := t.TempDir()
	custom := t.TempDir()
	materializeRecall(t, official, "http/cves/2099/CVE-2099-0001.yaml", "official")
	materializeRecall(t, custom, "http/custom/my-check.yaml", "custom")
	materializeRecall(t, custom, "file/scripts/run.yaml", "non-http")

	refs := []TemplateRef{
		{ID: "CVE-2099-0001", Path: "http/cves/2099/CVE-2099-0001.yaml"},
		{ID: "my-check", Path: "http/custom/my-check.yaml"},
		{ID: "missing", Path: "http/nowhere/gone.yaml"},
		{ID: "code-run", Path: "file/scripts/run.yaml"},
	}
	paths := resolveTemplatePaths([]string{official, custom}, refs)
	if len(paths) != 2 {
		t.Fatalf("应命中 2 个模板路径: %v", paths)
	}
	if !containsPath(paths, filepath.Join(official, "http/cves/2099/CVE-2099-0001.yaml")) ||
		!containsPath(paths, filepath.Join(custom, "http/custom/my-check.yaml")) {
		t.Fatalf("多根按序解析失败: %v", paths)
	}

	// 单根旧语义
	paths2 := resolveTemplatePaths([]string{official}, refs[:1])
	if len(paths2) != 1 || paths2[0] != filepath.Join(official, "http/cves/2099/CVE-2099-0001.yaml") {
		t.Fatalf("单根解析被破坏: %v", paths2)
	}

	// 无根：全跳过
	if paths3 := resolveTemplatePaths(nil, refs); len(paths3) != 0 {
		t.Fatalf("无根配置应全跳过: %v", paths3)
	}
}

func TestNormalizeSeverities(t *testing.T) {
	got := normalizeSeverities([]string{"Critical", " HIGH ", "bogus", "medium"})
	if len(got) != 3 || got[0] != "critical" || got[1] != "high" || got[2] != "medium" {
		t.Fatalf("severity 复核失败: %v", got)
	}
	if len(normalizeSeverities(nil)) != 0 {
		t.Fatal("空集合应为空")
	}
}

func TestEnqueueDedupEmptyFields(t *testing.T) {
	store := &memJobStore{}
	svc := New(Options{Store: store})
	svc.Enqueue(Task{ProjectID: "p", Target: "", Product: "y"})
	svc.Enqueue(Task{ProjectID: "p", Target: "http://x", Product: ""})
	if len(store.taskQueued) != 0 {
		t.Fatal("空 target/product 不应入队")
	}
}

func containsPath(paths []string, want string) bool {
	for _, p := range paths {
		if p == want {
			return true
		}
	}
	return false
}

package service

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
)

func progressTestTime(hour, min int) time.Time {
	return time.Date(2026, 1, 2, hour, min, 0, 0, time.UTC)
}

func progressTestResult(typ, source string, data map[string]interface{}, at time.Time) repo.TaskProgressResult {
	return repo.TaskProgressResult{ID: "r", Type: typ, Source: source, Data: data, CreatedAt: at}
}

func progressTestTargetOrder(m *TaskProgressMatrix) []string {
	out := make([]string, 0, len(m.Targets))
	for _, t := range m.Targets {
		out = append(out, t.Target)
	}
	return out
}

func progressTestStageIDs(m *TaskProgressMatrix) []string {
	out := make([]string, 0, len(m.Stages))
	for _, s := range m.Stages {
		out = append(out, s.ID)
	}
	return out
}

// ---------------------------------------------------------------------------
// 归一化
// ---------------------------------------------------------------------------

func TestNormalizeProgressTargetKey(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"scheme+port+path+query+fragment", "https://WWW.Example.com:8443/a/b?x=1#f", "www.example.com"},
		{"userinfo+trailing dot", "http://user:pass@Example.COM./", "example.com"},
		{"wildcard", "*.Example.com", "example.com"},
		{"host:port", "EXAMPLE.com:443", "example.com"},
		{"ipv4:port", "192.168.1.10:8080", "192.168.1.10"},
		{"cidr masked", "10.1.2.3/8", "10.0.0.0/8"},
		{"cidr canonical", "10.0.0.0/8", "10.0.0.0/8"},
		{"ipv6", "2001:DB8::1", "2001:db8::1"},
		{"bracketed ipv6 with port", "[2001:db8::1]:443", "2001:db8::1"},
		{"underscore label", "_dmarc.example.com", "_dmarc.example.com"},
		{"plain domain", "example.com", "example.com"},
		{"scheme without host", "  http:// ", ""},
		{"space inside", "bad host", ""},
		{"empty", "", ""},
		{"leading hyphen label", "-bad.example.com", ""},
		{"ip with prefix", "1.2.3.4/24", "1.2.3.0/24"},
		{"path stripped", "http://example.com/a/b", "example.com"},
		{"ipv6 cidr", "2001:db8::/32", "2001:db8::/32"},
		{"host:port then path", "sub.example.com:8443/x", "sub.example.com"},
	}
	for _, tc := range cases {
		if got := NormalizeProgressTargetKey(tc.in); got != tc.want {
			t.Errorf("[%s] NormalizeProgressTargetKey(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
	}
}

// ---------------------------------------------------------------------------
// 阶段映射
// ---------------------------------------------------------------------------

func TestProgressStageForResult(t *testing.T) {
	cases := []struct {
		typ, source, want string
	}{
		{"subdomain", "", TaskProgressStageSubdomain},
		{"takeover", "", TaskProgressStageTakeover},
		{"port", "gogo", TaskProgressStagePort},
		{"service", "fingerprint", TaskProgressStageService},
		{"crawler", "gospider", TaskProgressStageCrawler},
		{"dirscan", "", TaskProgressStageDirScan},
		{"sensitive", "", TaskProgressStageSensitive},
		{"fileleak", "", TaskProgressStageFileLeak},
		{"vhost", "", TaskProgressStageVhost},
		{"vuln", "nuclei", TaskProgressStageVuln},
		{"exposure", "主动扫描", TaskProgressStageExposure},
		{"clue", "wayback", TaskProgressStageClue},
		{"site_verdict", "dirscan", TaskProgressStageSiteVerdict},
		// UrlResult 按 source 分类
		{"url", "katana", TaskProgressStageCrawler},
		{"url", "crawler", TaskProgressStageCrawler},
		{"url", "dirscan", TaskProgressStageDirScan},
		{"url", "wih", TaskProgressStageAPIProbe},
		{"url", "api_probe", TaskProgressStageAPIProbe},
		{"url", "js_env_host", TaskProgressStageJSClue},
		{"url", "js_auth_hint", TaskProgressStageJSClue},
		// 大小写/空白容错
		{"URL", " Katana ", TaskProgressStageCrawler},
		{" Site_Verdict ", "", TaskProgressStageSiteVerdict},
		// 不归属任何阶段的结果类型
		{"url", "", ""},
		{"url", "httpx", ""},
		{"app", "", ""},
		{"miniapp", "", ""},
		{"monitor", "", ""},
		{"", "", ""},
	}
	for _, tc := range cases {
		if got := ProgressStageForResult(tc.typ, tc.source); got != tc.want {
			t.Errorf("ProgressStageForResult(%q, %q) = %q, want %q", tc.typ, tc.source, got, tc.want)
		}
	}
}

func TestExtractProgressResultHost(t *testing.T) {
	cases := []struct {
		name        string
		typ, source string
		data        map[string]interface{}
		want        string
	}{
		{
			name: "js_env_host 归到页面 target 而非 env host",
			typ:  "url", source: "js_env_host",
			data: map[string]interface{}{"target": "https://www.example.com/app", "host": "cdn.evil.net", "url": "https://static.evil.net"},
			want: "www.example.com",
		},
		{
			name: "js_auth_hint 取 target",
			typ:  "url", source: "js_auth_hint",
			data: map[string]interface{}{"target": "https://www.example.com/", "url": "https://www.example.com/"},
			want: "www.example.com",
		},
		{
			name: "js_auth_hint target 为空回退 url",
			typ:  "url", source: "js_auth_hint",
			data: map[string]interface{}{"target": "", "url": "https://www.example.com/x"},
			want: "www.example.com",
		},
		{
			name: "wih 取 target 而非 url",
			typ:  "url", source: "wih",
			data: map[string]interface{}{"target": "https://www.example.com/api", "url": "https://other.example.org/api"},
			want: "www.example.com",
		},
		{
			name: "katana 爬虫取 url",
			typ:  "url", source: "katana",
			data: map[string]interface{}{"url": "https://a.example.com/x", "target": "https://example.com"},
			want: "a.example.com",
		},
		{
			name: "dirscan 取 url",
			typ:  "url", source: "dirscan",
			data: map[string]interface{}{"url": "http://a.example.com:8080/admin", "target": "example.com"},
			want: "a.example.com",
		},
		{
			name: "subdomain 取 subdomain 而非 domain",
			typ:  "subdomain",
			data: map[string]interface{}{"subdomain": "a.example.com", "domain": "example.com"},
			want: "a.example.com",
		},
		{
			name: "takeover 取 subdomain",
			typ:  "takeover",
			data: map[string]interface{}{"subdomain": "CNAME.example.com", "cname": "x.github.io"},
			want: "cname.example.com",
		},
		{
			name: "port 取 host",
			typ:  "port",
			data: map[string]interface{}{"host": "1.2.3.4", "ip": "1.2.3.4", "port": "80"},
			want: "1.2.3.4",
		},
		{
			name: "service 取 host 而非 url",
			typ:  "service",
			data: map[string]interface{}{"url": "http://www.example.com:8080", "host": "www.example.com"},
			want: "www.example.com",
		},
		{
			name: "site_verdict 取 host",
			typ:  "site_verdict",
			data: map[string]interface{}{"origin": "https://sub.example.com", "host": "sub.example.com"},
			want: "sub.example.com",
		},
		{
			name: "exposure 取 host 而非 target",
			typ:  "exposure",
			data: map[string]interface{}{"target": "http://raw.example.com:81/x", "host": "host.example.com"},
			want: "host.example.com",
		},
		{
			name: "clue 取 domain",
			typ:  "clue",
			data: map[string]interface{}{"domain": "example.com", "value": "https://other.example.org"},
			want: "example.com",
		},
		{
			name: "vhost 取 host",
			typ:  "vhost",
			data: map[string]interface{}{"host": "vhost.example.com", "domain": "example.com", "url": "http://vhost.example.com"},
			want: "vhost.example.com",
		},
		{
			name: "vuln 取 target url 的主机",
			typ:  "vuln",
			data: map[string]interface{}{"target": "https://www.example.com/vuln?id=1", "ip": "1.2.3.4"},
			want: "www.example.com",
		},
		{
			name: "sensitive 取 target",
			typ:  "sensitive",
			data: map[string]interface{}{"target": "http://www.example.com:8080/.env", "url": "http://other.example.org/"},
			want: "www.example.com",
		},
		{
			name: "fileleak 取 target",
			typ:  "fileleak",
			data: map[string]interface{}{"target": "www.example.com", "url": "http://other.example.org/backup.zip"},
			want: "www.example.com",
		},
		{
			name: "非字符串字段回退下一个字段",
			typ:  "service",
			data: map[string]interface{}{"host": 123, "url": "http://ok.example.com/"},
			want: "ok.example.com",
		},
		{
			name: "无主机字段",
			typ:  "vuln",
			data: map[string]interface{}{"port": "80", "severity": "high"},
			want: "",
		},
		{
			name: "nil Data",
			typ:  "vuln",
			data: nil,
			want: "",
		},
		{
			name: "仅空白/非法主机",
			typ:  "port",
			data: map[string]interface{}{"host": "  ", "ip": "bad host"},
			want: "",
		},
	}
	for _, tc := range cases {
		if got := ExtractProgressResultHost(tc.typ, tc.source, tc.data); got != tc.want {
			t.Errorf("[%s] ExtractProgressResultHost = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// ---------------------------------------------------------------------------
// 阶段启用
// ---------------------------------------------------------------------------

func progressTestTrueStages(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for id, on := range m {
		if on {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

func TestEnabledStagesForTask(t *testing.T) {
	cases := []struct {
		name string
		task *models.Task
		want []string
	}{
		{
			name: "full 预设",
			task: &models.Task{Type: models.TaskTypeFull},
			want: []string{TaskProgressStageAPIProbe, TaskProgressStageCrawler, TaskProgressStageDirScan, TaskProgressStagePort, TaskProgressStageSensitive, TaskProgressStageService, TaskProgressStageSiteVerdict, TaskProgressStageSubdomain, TaskProgressStageTakeover, TaskProgressStageVuln},
		},
		{
			name: "subdomain 预设",
			task: &models.Task{Type: models.TaskTypeSubdomain},
			want: []string{TaskProgressStageService, TaskProgressStageSubdomain},
		},
		{
			name: "port_scan 预设",
			task: &models.Task{Type: models.TaskTypePortScan},
			want: []string{TaskProgressStagePort, TaskProgressStageService},
		},
		{
			name: "takeover 预设",
			task: &models.Task{Type: models.TaskTypeTakeover},
			want: []string{TaskProgressStageService, TaskProgressStageSubdomain, TaskProgressStageTakeover},
		},
		{
			name: "scan_types 覆盖预设（subdomain）",
			task: &models.Task{Type: models.TaskTypeFull, Config: models.TaskConfig{ScanTypes: []string{"subdomain"}}},
			want: []string{TaskProgressStageService, TaskProgressStageSubdomain},
		},
		{
			name: "scan_types 带依赖（dir_scan）",
			task: &models.Task{Type: models.TaskTypeCustom, Config: models.TaskConfig{ScanTypes: []string{"dir_scan"}}},
			want: []string{TaskProgressStageDirScan, TaskProgressStagePort, TaskProgressStageService, TaskProgressStageSiteVerdict},
		},
		{
			name: "scan_types 大小写容错（VULN_SCAN）",
			task: &models.Task{Type: models.TaskTypeCustom, Config: models.TaskConfig{ScanTypes: []string{"VULN_SCAN"}}},
			want: []string{TaskProgressStagePort, TaskProgressStageService, TaskProgressStageVuln},
		},
		{
			name: "scan_types js_audit 带依赖",
			task: &models.Task{Type: models.TaskTypeCustom, Config: models.TaskConfig{ScanTypes: []string{"js_audit"}}},
			want: []string{TaskProgressStageCrawler, TaskProgressStageJSClue, TaskProgressStagePort, TaskProgressStageService, TaskProgressStageSiteVerdict},
		},
		{
			name: "crawler WatchCrawl 只跑爬虫",
			task: &models.Task{Type: models.TaskTypeCrawler, Config: models.TaskConfig{WatchCrawl: true}},
			want: []string{TaskProgressStageCrawler, TaskProgressStageSiteVerdict},
		},
		{
			name: "crawler 普通",
			task: &models.Task{Type: models.TaskTypeCrawler},
			want: []string{TaskProgressStageCrawler, TaskProgressStagePort, TaskProgressStageService, TaskProgressStageSiteVerdict},
		},
		{
			name: "exposure_scan 独立任务",
			task: &models.Task{Type: models.TaskTypeExposure},
			want: []string{TaskProgressStageExposure},
		},
		{
			name: "clue_hunt 独立任务",
			task: &models.Task{Type: models.TaskTypeClueHunt},
			want: []string{TaskProgressStageClue},
		},
		{
			name: "service_identify 独立任务",
			task: &models.Task{Type: models.TaskTypeServiceID},
			want: []string{TaskProgressStageService},
		},
		{
			name: "service_detect 历史值等价 service_identify",
			task: &models.Task{Type: models.TaskTypeServiceDetect},
			want: []string{TaskProgressStageService},
		},
		{
			name: "未知类型无启用阶段",
			task: &models.Task{Type: models.TaskType("unknown")},
			want: []string{},
		},
		{
			name: "nil 任务",
			task: nil,
			want: []string{},
		},
	}
	for _, tc := range cases {
		got := progressTestTrueStages(enabledStagesForTask(tc.task))
		sort.Strings(tc.want)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("[%s] enabled stages = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestEnabledStagesForTask_Collection(t *testing.T) {
	got := enabledStagesForTask(&models.Task{Type: models.TaskTypeCollection})
	for _, id := range []string{
		TaskProgressStageSubdomain, TaskProgressStageService, TaskProgressStageCrawler,
		TaskProgressStageJSClue, TaskProgressStageAPIProbe, TaskProgressStageDirScan,
		TaskProgressStageSensitive, TaskProgressStageSiteVerdict,
	} {
		if !got[id] {
			t.Errorf("collection 预设应启用阶段 %q", id)
		}
	}
	for _, id := range []string{TaskProgressStageVuln, TaskProgressStageExposure, TaskProgressStageClue} {
		if got[id] {
			t.Errorf("collection 预设不应启用阶段 %q", id)
		}
	}
}

// ---------------------------------------------------------------------------
// 目标行归并
// ---------------------------------------------------------------------------

func TestProgressTargetResolver(t *testing.T) {
	res := newProgressTargetResolver([]string{
		"example.com", "a.sub.example.com", "10.0.0.0/8", "10.1.0.0/16", "1.2.3.4",
	})
	cases := []struct {
		host   string
		want   string
		wantOK bool
	}{
		{"example.com", "example.com", true},
		{"x.example.com", "example.com", true},
		{"b.a.sub.example.com", "a.sub.example.com", true},
		{"a.sub.example.com", "a.sub.example.com", true},
		{"deep.x.example.com", "example.com", true},
		{"badexample.com", "", false},
		{"example.com.evil.net", "", false},
		{"other.org", "", false},
		{"10.1.2.3", "10.1.0.0/16", true},
		{"10.9.9.9", "10.0.0.0/8", true},
		{"192.168.1.1", "", false},
		{"1.2.3.4", "1.2.3.4", true},
		{"1.2.3.5", "", false},
		{"sub.1.2.3.4", "", false},
	}
	for _, tc := range cases {
		got, ok := res.resolve(tc.host)
		if ok != tc.wantOK || got != tc.want {
			t.Errorf("resolve(%q) = (%q, %v), want (%q, %v)", tc.host, got, ok, tc.want, tc.wantOK)
		}
	}
}

// ---------------------------------------------------------------------------
// 状态推导
// ---------------------------------------------------------------------------

func TestDeriveProgressCell(t *testing.T) {
	seen := time.Date(2026, 1, 2, 11, 0, 0, 0, time.FixedZone("CST", 8*3600))
	seenUTC := "2026-01-02T03:00:00Z"
	cases := []struct {
		name       string
		enabled    bool
		count      int
		lastSeen   time.Time
		taskStatus string
		wantStatus string
		wantDetail string
		wantSeen   string
	}{
		{"未启用且已完成", false, 0, time.Time{}, "completed", "skipped", "未启用", ""},
		{"未启用但有结果（不应发生：证据覆盖）", false, 3, seen, "running", "skipped", "未启用", ""},
		{"completed 有产出", true, 2, seen, "completed", "done", "", seenUTC},
		{"completed 零产出", true, 0, time.Time{}, "completed", "done", "任务已完成，该阶段无产出", ""},
		{"failed 零产出", true, 0, time.Time{}, "failed", "failed", "任务已失败，该阶段无产出", ""},
		{"failed 部分产出", true, 1, seen, "failed", "done", "任务已失败，已有部分产出，结果可能不完整", seenUTC},
		{"cancelled 零产出", true, 0, time.Time{}, "cancelled", "skipped", "任务已取消，该阶段未产出", ""},
		{"cancelled 部分产出", true, 4, seen, "cancelled", "done", "任务已取消，已有部分产出，结果可能不完整", seenUTC},
		{"paused 零产出", true, 0, time.Time{}, "paused", "pending", "任务已暂停，尚无产出", ""},
		{"paused 已产出", true, 1, seen, "paused", "running", "任务已暂停，已有部分产出，可能仍有新增", seenUTC},
		{"running 已产出", true, 5, seen, "running", "running", "任务进行中，已有部分产出，可能仍有新增", seenUTC},
		{"running 零产出", true, 0, time.Time{}, "running", "pending", "", ""},
		{"pending 零产出", true, 0, time.Time{}, "pending", "pending", "", ""},
		{"queued 零产出（按未结束处理）", true, 0, time.Time{}, "queued", "pending", "", ""},
		{"未知状态有产出", true, 1, seen, "weird", "running", "任务进行中，已有部分产出，可能仍有新增", seenUTC},
	}
	for _, tc := range cases {
		cell := deriveProgressCell(tc.enabled, tc.count, tc.lastSeen, tc.taskStatus)
		if cell.Status != tc.wantStatus {
			t.Errorf("[%s] status = %q, want %q", tc.name, cell.Status, tc.wantStatus)
		}
		if cell.Detail != tc.wantDetail {
			t.Errorf("[%s] detail = %q, want %q", tc.name, cell.Detail, tc.wantDetail)
		}
		if cell.Count != tc.count {
			t.Errorf("[%s] count = %d, want %d", tc.name, cell.Count, tc.count)
		}
		gotSeen := ""
		if cell.LastSeenAt != nil {
			gotSeen = *cell.LastSeenAt
		}
		if gotSeen != tc.wantSeen {
			t.Errorf("[%s] last_seen_at = %q, want %q", tc.name, gotSeen, tc.wantSeen)
		}
		if cell.StartedAt != nil || cell.FinishedAt != nil {
			t.Errorf("[%s] started_at/finished_at 必须为空，不得伪造", tc.name)
		}
	}
}

// ---------------------------------------------------------------------------
// 聚合（归并 / 状态 / 时间 / 排序）
// ---------------------------------------------------------------------------

func progressTestMatrixFixture() (*models.Task, []repo.TaskProgressResult) {
	task := &models.Task{
		Type:   models.TaskTypeCustom,
		Status: models.TaskStatusRunning,
		// subdomain → 计划仅启用 subdomain（HTTPProbe 一并启用 → service）
		Config:  models.TaskConfig{ScanTypes: []string{"subdomain"}},
		Targets: []string{"https://Example.com:443/path", "10.0.0.5", "10.0.0.0/24", "bad host", "example.com"},
	}
	cst := time.FixedZone("CST", 8*3600)
	results := []repo.TaskProgressResult{
		progressTestResult("subdomain", "", map[string]interface{}{"subdomain": "a.example.com", "domain": "example.com"}, progressTestTime(10, 0)),
		progressTestResult("subdomain", "", map[string]interface{}{"subdomain": "b.example.com"}, time.Date(2026, 1, 2, 19, 0, 0, 0, cst)),
		progressTestResult("service", "fingerprint", map[string]interface{}{"host": "www.example.com", "url": "http://www.example.com:8080"}, progressTestTime(10, 30)),
		progressTestResult("port", "gogo", map[string]interface{}{"host": "10.0.0.7"}, progressTestTime(10, 10)),
		progressTestResult("url", "js_env_host", map[string]interface{}{"target": "https://www.example.com/app", "host": "cdn.other.net"}, progressTestTime(11, 30)),
		progressTestResult("crawler", "gospider", map[string]interface{}{"url": "https://blog.other.org/p"}, progressTestTime(10, 20)),
		progressTestResult("url", "katana", map[string]interface{}{"url": "https://auto.example.org/x", "target": "https://example.com"}, progressTestTime(10, 25)),
		progressTestResult("app", "", map[string]interface{}{"host": "ignored.example.com"}, progressTestTime(10, 26)),
		progressTestResult("vuln", "nuclei", map[string]interface{}{"port": "80", "severity": "high"}, progressTestTime(10, 27)),
		progressTestResult("sensitive", "", map[string]interface{}{"url": "https://api.example.com/.env"}, progressTestTime(11, 40)),
		progressTestResult("exposure", "主动扫描", map[string]interface{}{"target": "https://9.9.9.9/x"}, progressTestTime(10, 40)),
		progressTestResult("clue", "wayback", map[string]interface{}{"domain": "example.org"}, progressTestTime(10, 45)),
		progressTestResult("vuln", "nuclei", map[string]interface{}{"target": "10.0.0.9:443"}, progressTestTime(11, 50)),
		progressTestResult("port", "gogo", map[string]interface{}{"host": "10.0.0.5"}, progressTestTime(10, 50)),
		progressTestResult("monitor", "", map[string]interface{}{"url": "https://example.com/"}, progressTestTime(10, 55)),
	}
	return task, results
}

func TestBuildTaskProgressMatrix_MergeStagesAndTimes(t *testing.T) {
	task, results := progressTestMatrixFixture()
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	m := BuildTaskProgressMatrix("task-1", task, results, false, TaskProgressOptions{}, now)

	if m.TaskID != "task-1" || m.TaskStatus != "running" {
		t.Errorf("task_id/task_status = %q/%q", m.TaskID, m.TaskStatus)
	}
	if m.GeneratedAt != "2026-01-02T12:00:00Z" {
		t.Errorf("generated_at = %q", m.GeneratedAt)
	}
	if m.Truncated {
		t.Errorf("未超限时 truncated 应为 false")
	}

	// 阶段静态定义固定有序
	wantStageIDs := []string{
		"subdomain", "takeover", "port", "service",
		"crawler", "api_probe", "js_clue", "dirscan", "sensitive", "fileleak", "vhost",
		"vuln", "exposure", "clue", "site_verdict",
	}
	if got := progressTestStageIDs(m); !reflect.DeepEqual(got, wantStageIDs) {
		t.Errorf("stages order = %v, want %v", got, wantStageIDs)
	}
	for _, def := range m.Stages {
		if def.Label == "" || def.Group == "" {
			t.Errorf("阶段 %q 缺少 label/group", def.ID)
		}
	}

	// 目标行顺序：输入目标按原顺序（归一化去重），额外行按字典序
	wantTargets := []string{"example.com", "10.0.0.5", "10.0.0.0/24", "9.9.9.9", "auto.example.org", "blog.other.org", "example.org"}
	if got := progressTestTargetOrder(m); !reflect.DeepEqual(got, wantTargets) {
		t.Fatalf("targets order = %v, want %v", got, wantTargets)
	}

	// 每个目标包含全部 15 个阶段
	for _, row := range m.Targets {
		if len(row.Stages) != len(wantStageIDs) {
			t.Errorf("目标 %q 阶段数 = %d, want %d", row.Target, len(row.Stages), len(wantStageIDs))
		}
		for id, cell := range row.Stages {
			if cell.StartedAt != nil || cell.FinishedAt != nil {
				t.Errorf("目标 %q 阶段 %q 不应有 started_at/finished_at", row.Target, id)
			}
		}
	}

	// unattributed 与未映射类型
	if !reflect.DeepEqual(m.Unattributed, map[string]int{"vuln": 1}) {
		t.Errorf("unattributed = %v, want map[vuln:1]", m.Unattributed)
	}

	rowByKey := func(key string) TargetProgress {
		for _, row := range m.Targets {
			if row.Target == key {
				return row
			}
		}
		t.Fatalf("缺少目标行 %q", key)
		return TargetProgress{}
	}
	checkCell := func(key, stage, wantStatus string, wantCount int, wantSeen, wantDetail string) {
		t.Helper()
		cell, ok := rowByKey(key).Stages[stage]
		if !ok {
			t.Fatalf("目标 %q 缺少阶段 %q", key, stage)
		}
		if cell.Status != wantStatus || cell.Count != wantCount {
			t.Errorf("[%s/%s] status,count = %q,%d, want %q,%d (detail=%q)", key, stage, cell.Status, cell.Count, wantStatus, wantCount, cell.Detail)
		}
		gotSeen := ""
		if cell.LastSeenAt != nil {
			gotSeen = *cell.LastSeenAt
		}
		if gotSeen != wantSeen {
			t.Errorf("[%s/%s] last_seen_at = %q, want %q", key, stage, gotSeen, wantSeen)
		}
		if cell.Detail != wantDetail {
			t.Errorf("[%s/%s] detail = %q, want %q", key, stage, cell.Detail, wantDetail)
		}
	}

	// example.com 行：子域 a/b 归并计数、取最新 created_at（CST 转 UTC）
	checkCell("example.com", "subdomain", "running", 2, "2026-01-02T11:00:00Z", "任务进行中，已有部分产出，可能仍有新增")
	// service：www.example.com → example.com
	checkCell("example.com", "service", "running", 1, "2026-01-02T10:30:00Z", "任务进行中，已有部分产出，可能仍有新增")
	// js_env_host 按 target 归到 example.com，而不是 cdn.other.net
	checkCell("example.com", "js_clue", "running", 1, "2026-01-02T11:30:00Z", "任务进行中，已有部分产出，可能仍有新增")
	// sensitive 按 url 主机 api.example.com → example.com
	checkCell("example.com", "sensitive", "running", 1, "2026-01-02T11:40:00Z", "任务进行中，已有部分产出，可能仍有新增")
	// port 计划未启用，但全任务有 port 结果 → 证据覆盖为启用；本行 0 条 → pending
	checkCell("example.com", "port", "pending", 0, "", "")
	// vuln 计划未启用，但全任务有 vuln 证据 → 本行 0 条 → pending
	checkCell("example.com", "vuln", "pending", 0, "", "")
	// exposure / clue 同理（证据来自自动行）
	checkCell("example.com", "exposure", "pending", 0, "", "")
	checkCell("example.com", "clue", "pending", 0, "", "")
	// 未启用且全任务也无证据 → skipped
	checkCell("example.com", "dirscan", "skipped", 0, "", "未启用")
	checkCell("example.com", "takeover", "skipped", 0, "", "未启用")
	// crawler：计划未启用，但额外行 blog.other.org / auto.example.org 有爬虫结果 → 证据覆盖为启用；
	// 本行 0 条 → pending
	checkCell("example.com", "crawler", "pending", 0, "", "")
	checkCell("example.com", "site_verdict", "skipped", 0, "", "未启用")

	// IP 输入只做精确匹配：10.0.0.5 的 port 归自己
	checkCell("10.0.0.5", "port", "running", 1, "2026-01-02T10:50:00Z", "任务进行中，已有部分产出，可能仍有新增")
	// CIDR 输入：10.0.0.7 与 10.0.0.9 归到 10.0.0.0/24
	checkCell("10.0.0.0/24", "port", "running", 1, "2026-01-02T10:10:00Z", "任务进行中，已有部分产出，可能仍有新增")
	checkCell("10.0.0.0/24", "vuln", "running", 1, "2026-01-02T11:50:00Z", "任务进行中，已有部分产出，可能仍有新增")

	// 额外行：crawler url → blog.other.org；katana 取 url → auto.example.org
	checkCell("blog.other.org", "crawler", "running", 1, "2026-01-02T10:20:00Z", "任务进行中，已有部分产出，可能仍有新增")
	checkCell("auto.example.org", "crawler", "running", 1, "2026-01-02T10:25:00Z", "任务进行中，已有部分产出，可能仍有新增")
	checkCell("9.9.9.9", "exposure", "running", 1, "2026-01-02T10:40:00Z", "任务进行中，已有部分产出，可能仍有新增")
	checkCell("example.org", "clue", "running", 1, "2026-01-02T10:45:00Z", "任务进行中，已有部分产出，可能仍有新增")
}

func TestBuildTaskProgressMatrix_Deterministic(t *testing.T) {
	task, results := progressTestMatrixFixture()
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	m1 := BuildTaskProgressMatrix("task-1", task, results, false, TaskProgressOptions{}, now)

	reversed := make([]repo.TaskProgressResult, len(results))
	for i := range results {
		reversed[len(results)-1-i] = results[i]
	}
	m2 := BuildTaskProgressMatrix("task-1", task, reversed, false, TaskProgressOptions{}, now)

	b1, err := json.Marshal(m1)
	if err != nil {
		t.Fatalf("marshal m1: %v", err)
	}
	b2, err := json.Marshal(m2)
	if err != nil {
		t.Fatalf("marshal m2: %v", err)
	}
	if string(b1) != string(b2) {
		t.Errorf("结果顺序变化不应改变矩阵输出\nm1=%s\nm2=%s", b1, b2)
	}
	// 语义检查：反转后计数/最近时间/行序一致
	if !reflect.DeepEqual(m1, m2) {
		t.Errorf("反转结果顺序后矩阵不一致")
	}
}

func TestBuildTaskProgressMatrix_CompletedAndEmpty(t *testing.T) {
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	task := &models.Task{
		Type:    models.TaskTypePortScan,
		Status:  models.TaskStatusCompleted,
		Targets: []string{},
	}
	m := BuildTaskProgressMatrix("task-empty", task, nil, false, TaskProgressOptions{}, now)
	if m.Targets == nil || len(m.Targets) != 0 {
		t.Errorf("无目标时应返回空切片而非 nil，got %#v", m.Targets)
	}
	if m.Truncated || m.Unattributed != nil {
		t.Errorf("空任务不应 truncated/unattributed: %v / %v", m.Truncated, m.Unattributed)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(raw), `"targets":[]`) {
		t.Errorf("JSON 应输出 targets:[]，got %s", raw)
	}
	if strings.Contains(string(raw), `"unattributed"`) {
		t.Errorf("空 unattributed 应省略，got %s", raw)
	}
	if strings.Contains(string(raw), `"started_at"`) || strings.Contains(string(raw), `"finished_at"`) {
		t.Errorf("started_at/finished_at 为空时应省略，got %s", raw)
	}
	if strings.Contains(string(raw), `"last_seen_at"`) {
		t.Errorf("无结果时不应输出 last_seen_at，got %s", raw)
	}

	// completed 无结果：计划启用的阶段为 done（detail 说明无产出），未启用的为 skipped
	task2 := &models.Task{Type: models.TaskTypePortScan, Status: models.TaskStatusCompleted, Targets: []string{"example.com"}}
	m2 := BuildTaskProgressMatrix("task-2", task2, nil, false, TaskProgressOptions{}, now)
	cell := m2.Targets[0].Stages[TaskProgressStagePort]
	if cell.Status != "done" || cell.Count != 0 || cell.Detail != "任务已完成，该阶段无产出" {
		t.Errorf("completed 零产出 port = %+v", cell)
	}
	if cell := m2.Targets[0].Stages[TaskProgressStageVuln]; cell.Status != "skipped" || cell.Detail != "未启用" {
		t.Errorf("未启用 vuln = %+v", cell)
	}

	// failed 无结果：failed；证据覆盖阶段仍按「无产出」failed，不会变成 skipped
	failedTask := &models.Task{Type: models.TaskTypePortScan, Status: models.TaskStatusFailed, Targets: []string{"example.com"}}
	m3 := BuildTaskProgressMatrix("task-3", failedTask, nil, false, TaskProgressOptions{}, now)
	if cell := m3.Targets[0].Stages[TaskProgressStagePort]; cell.Status != "failed" || cell.Detail != "任务已失败，该阶段无产出" {
		t.Errorf("failed 零产出 port = %+v", cell)
	}
	if cell := m3.Targets[0].Stages[TaskProgressStageVuln]; cell.Status != "skipped" {
		t.Errorf("failed 未启用 vuln = %+v", cell)
	}
}

func TestBuildTaskProgressMatrix_Truncation(t *testing.T) {
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)

	// 输入目标超过 MaxTargets：保留前 MaxTargets 个，结果归到被截掉目标时进 unattributed
	task := &models.Task{Type: models.TaskTypePortScan, Status: models.TaskStatusCompleted, Targets: []string{"a.com", "b.com", "c.com"}}
	results := []repo.TaskProgressResult{
		progressTestResult("port", "gogo", map[string]interface{}{"host": "a.com"}, now),
		progressTestResult("port", "gogo", map[string]interface{}{"host": "c.com"}, now),
		progressTestResult("port", "gogo", map[string]interface{}{"host": "d.com"}, now),
	}
	m := BuildTaskProgressMatrix("t", task, results, false, TaskProgressOptions{MaxTargets: 2}, now)
	if got := progressTestTargetOrder(m); !reflect.DeepEqual(got, []string{"a.com", "b.com"}) {
		t.Errorf("targets = %v, want [a.com b.com]", got)
	}
	if !m.Truncated {
		t.Errorf("输入目标超限应 truncated=true")
	}
	if !reflect.DeepEqual(m.Unattributed, map[string]int{"port": 2}) {
		t.Errorf("unattributed = %v, want map[port:2]", m.Unattributed)
	}
	if cell := m.Targets[0].Stages[TaskProgressStagePort]; cell.Status != "done" || cell.Count != 1 {
		t.Errorf("a.com port = %+v", cell)
	}
	if cell := m.Targets[1].Stages[TaskProgressStagePort]; cell.Status != "done" || cell.Count != 0 || cell.Detail != "任务已完成，该阶段无产出" {
		t.Errorf("b.com port = %+v", cell)
	}

	// 额外行受剩余容量限制（输入 1 + 自动 1 = MaxTargets 2），超出部分进 unattributed
	task2 := &models.Task{Type: models.TaskTypePortScan, Status: models.TaskStatusCompleted, Targets: []string{"example.com"}}
	results2 := []repo.TaskProgressResult{
		progressTestResult("subdomain", "", map[string]interface{}{"subdomain": "x.org"}, now),
		progressTestResult("port", "gogo", map[string]interface{}{"host": "a.net"}, now),
		progressTestResult("port", "gogo", map[string]interface{}{"host": "b.net"}, now),
	}
	m2 := BuildTaskProgressMatrix("t2", task2, results2, false, TaskProgressOptions{MaxTargets: 2}, now)
	if got := progressTestTargetOrder(m2); !reflect.DeepEqual(got, []string{"example.com", "x.org"}) {
		t.Errorf("targets = %v, want [example.com x.org]", got)
	}
	if !m2.Truncated {
		t.Errorf("自动行超限应 truncated=true")
	}
	if !reflect.DeepEqual(m2.Unattributed, map[string]int{"port": 2}) {
		t.Errorf("unattributed = %v, want map[port:2]", m2.Unattributed)
	}
	// subdomain 计划未启用但有证据 → example.com 为 done(count 0, 无产出)
	if cell := m2.Targets[0].Stages[TaskProgressStageSubdomain]; cell.Status != "done" || cell.Count != 0 || cell.Detail != "任务已完成，该阶段无产出" {
		t.Errorf("example.com subdomain = %+v", cell)
	}
	if cell := m2.Targets[1].Stages[TaskProgressStageSubdomain]; cell.Status != "done" || cell.Count != 1 {
		t.Errorf("x.org subdomain = %+v", cell)
	}

	// 结果集本身被截断（repo 层告知）：透传 truncated
	m3 := BuildTaskProgressMatrix("t3", task2, nil, true, TaskProgressOptions{}, now)
	if !m3.Truncated {
		t.Errorf("resultsTruncated=true 应透传为 truncated=true")
	}
}

func TestNormalizeTaskProgressOptions(t *testing.T) {
	cases := []struct {
		in   TaskProgressOptions
		want TaskProgressOptions
	}{
		{TaskProgressOptions{}, TaskProgressOptions{DefaultTaskProgressMaxTargets, DefaultTaskProgressMaxResults}},
		{TaskProgressOptions{-1, -5}, TaskProgressOptions{DefaultTaskProgressMaxTargets, DefaultTaskProgressMaxResults}},
		{TaskProgressOptions{10, 20}, TaskProgressOptions{10, 20}},
		{TaskProgressOptions{MaxTargets: 9999, MaxResults: 999999}, TaskProgressOptions{MaxTaskProgressMaxTargets, MaxTaskProgressMaxResults}},
	}
	for _, tc := range cases {
		if got := normalizeTaskProgressOptions(tc.in); got != tc.want {
			t.Errorf("normalizeTaskProgressOptions(%+v) = %+v, want %+v", tc.in, got, tc.want)
		}
	}
}

// ---------------------------------------------------------------------------
// 服务层（fake store，不依赖真实 DB）
// ---------------------------------------------------------------------------

type progressTestStore struct {
	task             *models.Task
	taskErr          error
	taskIDGot        string
	results          []repo.TaskProgressResult
	resultsTruncated bool
	resultsErr       error
	maxResultsGot    int
	listCalled       bool
}

func (f *progressTestStore) GetTaskForProgress(ctx context.Context, taskID string) (*models.Task, error) {
	f.taskIDGot = taskID
	if f.taskErr != nil {
		return nil, f.taskErr
	}
	return f.task, nil
}

func (f *progressTestStore) ListTaskProgressResults(ctx context.Context, taskID string, maxResults int) ([]repo.TaskProgressResult, bool, error) {
	f.listCalled = true
	f.maxResultsGot = maxResults
	if f.resultsErr != nil {
		return nil, false, f.resultsErr
	}
	return f.results, f.resultsTruncated, nil
}

func TestTaskProgressService_GetTaskProgressMatrix(t *testing.T) {
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	newSvc := func(store *progressTestStore) *TaskProgressService {
		return &TaskProgressService{store: store, now: func() time.Time { return now }}
	}

	t.Run("成功：trim taskID、默认上限、使用注入时钟", func(t *testing.T) {
		store := &progressTestStore{
			task: &models.Task{Type: models.TaskTypePortScan, Status: models.TaskStatusCompleted, Targets: []string{"example.com"}},
			results: []repo.TaskProgressResult{
				progressTestResult("port", "gogo", map[string]interface{}{"host": "example.com"}, progressTestTime(10, 0)),
			},
		}
		m, err := newSvc(store).GetTaskProgressMatrix(context.Background(), "  task-9  ", TaskProgressOptions{})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if store.taskIDGot != "task-9" {
			t.Errorf("store 收到 taskID = %q, want task-9", store.taskIDGot)
		}
		if store.maxResultsGot != DefaultTaskProgressMaxResults {
			t.Errorf("maxResults = %d, want %d", store.maxResultsGot, DefaultTaskProgressMaxResults)
		}
		if m.TaskID != "task-9" || m.TaskStatus != "completed" || m.GeneratedAt != "2026-01-02T12:00:00Z" {
			t.Errorf("matrix header = %q/%q/%q", m.TaskID, m.TaskStatus, m.GeneratedAt)
		}
		cell := m.Targets[0].Stages[TaskProgressStagePort]
		if cell.Status != "done" || cell.Count != 1 || cell.LastSeenAt == nil || *cell.LastSeenAt != "2026-01-02T10:00:00Z" {
			t.Errorf("port cell = %+v", cell)
		}
	})

	t.Run("选项超硬上限时收敛后再查询", func(t *testing.T) {
		store := &progressTestStore{task: &models.Task{Type: models.TaskTypePortScan, Status: models.TaskStatusCompleted}}
		_, err := newSvc(store).GetTaskProgressMatrix(context.Background(), "t", TaskProgressOptions{MaxTargets: 99999, MaxResults: 999999})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if store.maxResultsGot != MaxTaskProgressMaxResults {
			t.Errorf("maxResults = %d, want hard cap %d", store.maxResultsGot, MaxTaskProgressMaxResults)
		}
	})

	t.Run("空任务 ID", func(t *testing.T) {
		store := &progressTestStore{}
		_, err := newSvc(store).GetTaskProgressMatrix(context.Background(), "   ", TaskProgressOptions{})
		if !errors.Is(err, ErrTaskProgressMissingTaskID) {
			t.Errorf("err = %v, want ErrTaskProgressMissingTaskID", err)
		}
		if store.listCalled || store.taskIDGot != "" {
			t.Errorf("空 ID 不应访问存储")
		}
	})

	t.Run("任务不存在：透传 repo.ErrNotFound", func(t *testing.T) {
		store := &progressTestStore{taskErr: repo.ErrNotFound}
		_, err := newSvc(store).GetTaskProgressMatrix(context.Background(), "missing", TaskProgressOptions{})
		if !errors.Is(err, repo.ErrNotFound) {
			t.Errorf("err = %v, want repo.ErrNotFound", err)
		}
		if store.listCalled {
			t.Errorf("任务不存在时不应查询结果")
		}
	})

	t.Run("存储返回 nil 任务视为不存在", func(t *testing.T) {
		store := &progressTestStore{}
		_, err := newSvc(store).GetTaskProgressMatrix(context.Background(), "missing", TaskProgressOptions{})
		if !errors.Is(err, repo.ErrNotFound) {
			t.Errorf("err = %v, want repo.ErrNotFound", err)
		}
	})

	t.Run("结果查询失败向上返回", func(t *testing.T) {
		store := &progressTestStore{
			task:       &models.Task{Type: models.TaskTypePortScan, Status: models.TaskStatusRunning},
			resultsErr: errors.New("db down"),
		}
		_, err := newSvc(store).GetTaskProgressMatrix(context.Background(), "t", TaskProgressOptions{})
		if err == nil || !strings.Contains(err.Error(), "db down") {
			t.Errorf("err = %v, want contains db down", err)
		}
	})

	t.Run("结果截断标记透传", func(t *testing.T) {
		store := &progressTestStore{
			task:             &models.Task{Type: models.TaskTypePortScan, Status: models.TaskStatusRunning, Targets: []string{"example.com"}},
			resultsTruncated: true,
		}
		m, err := newSvc(store).GetTaskProgressMatrix(context.Background(), "t", TaskProgressOptions{})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if !m.Truncated {
			t.Errorf("truncated 应透传为 true")
		}
	})

	t.Run("服务或存储未初始化", func(t *testing.T) {
		var nilSvc *TaskProgressService
		if _, err := nilSvc.GetTaskProgressMatrix(context.Background(), "t", TaskProgressOptions{}); !errors.Is(err, ErrTaskProgressStoreNotReady) {
			t.Errorf("nil svc err = %v", err)
		}
		if _, err := (&TaskProgressService{}).GetTaskProgressMatrix(context.Background(), "t", TaskProgressOptions{}); !errors.Is(err, ErrTaskProgressStoreNotReady) {
			t.Errorf("nil store err = %v", err)
		}
	})
}

func TestNewTaskProgressService_Dependencies(t *testing.T) {
	svc := NewTaskProgressService()
	if svc == nil || svc.store == nil || svc.now == nil {
		t.Fatalf("NewTaskProgressService 返回不完整: %+v", svc)
	}
}

func TestTaskProgressStages_DefensiveCopy(t *testing.T) {
	a := TaskProgressStages()
	if len(a) != 15 {
		t.Fatalf("阶段数 = %d, want 15", len(a))
	}
	a[0].Label = "被改写"
	if b := TaskProgressStages(); b[0].Label == "被改写" {
		t.Errorf("TaskProgressStages 应返回副本，不应影响全局定义")
	}
}

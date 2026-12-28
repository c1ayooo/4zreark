package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/internal/creds"
	"github.com/c1ayooo/4zrouter/pier/deploy"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/ssh"
)

// 瘦安装的用例分两层：
//  1. 引导脚本本体：httptest 假网关 + 本机 sh 真跑脚本，验证「首次启动自取、
//     版本一致不拉、版本落后重拉、平台不可达先用本地的、彻底没有就明确失败」；
//  2. 部署链路：复用 fakeDeployHost（回环假 SSH 主机）验证 pier 路径与
//     keyboard-interactive 回退路径都只传引导配置、目标机经脚本自取成功。

const thinTestToken = "e2e-thin-token"

// thinWorkerBody 是假网关分发的「worker」：一个常驻 shell 脚本。
var thinWorkerBody = []byte("#!/bin/sh\nwhile :; do sleep 1; done\n")

// fakeNodeGateway 模拟节点网关的两个下载端点：/api/node/binary/version 与
// /api/node/binary（gzip 流）。校验 Authorization: Bearer <token>。
type fakeNodeGateway struct {
	token  string
	body   []byte // 解压后的 worker 内容
	server *httptest.Server

	mu           sync.Mutex
	versionHits  int
	downloadHits int
	authHeaders  []string
}

func startFakeNodeGateway(t *testing.T, token string, body []byte) *fakeNodeGateway {
	t.Helper()
	g := &fakeNodeGateway{token: token, body: body}
	mux := http.NewServeMux()
	authOK := func(r *http.Request) bool {
		g.mu.Lock()
		g.authHeaders = append(g.authHeaders, r.Header.Get("Authorization"))
		g.mu.Unlock()
		return r.Header.Get("Authorization") == "Bearer "+g.token
	}
	mux.HandleFunc("/api/node/binary/version", func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.versionHits++
		g.mu.Unlock()
		if !authOK(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(g.version()))
	})
	mux.HandleFunc("/api/node/binary", func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.downloadHits++
		g.mu.Unlock()
		if !authOK(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/gzip")
		zw := gzip.NewWriter(w)
		_, _ = zw.Write(g.body)
		_ = zw.Close()
	})
	g.server = httptest.NewServer(mux)
	t.Cleanup(g.server.Close)
	return g
}

func (g *fakeNodeGateway) version() string {
	sum := sha256.Sum256(g.body)
	return hex.EncodeToString(sum[:])[:12]
}

func (g *fakeNodeGateway) hits() (version, download int, auth []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.versionHits, g.downloadHits, append([]string(nil), g.authHeaders...)
}

// requireBootstrapShell 确认本机具备跑引导脚本的工具（sh 与 curl/wget 之一）。
// 这是用例的外部依赖，与 ZRE_PG_PASSWORD 一类环境门槛同等对待。
func requireBootstrapShell(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("本机没有 sh，跳过引导脚本用例")
	}
	if _, errC := exec.LookPath("curl"); errC != nil {
		if _, errW := exec.LookPath("wget"); errW != nil {
			t.Skip("本机没有 curl/wget，跳过引导脚本用例")
		}
	}
}

// writeThinBootstrap 把生成的引导脚本落到安装目录，并准备好脚本引用的网关证书
// 占位文件（测试走 http，证书内容不会被校验，但 curl 对 --cacert 指向的文件
// 要求存在）。
func writeThinBootstrap(t *testing.T, dir, platformURL, token string) string {
	t.Helper()
	script := thinBootstrapScript(thinBootstrapInput{dir: dir, platformURL: platformURL, token: token})
	path := filepath.Join(dir, thinBootstrapName)
	if err := os.WriteFile(path, []byte(script), thinBootstrapMode); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config", "node-gateway.crt"), []byte("test-ca"), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// runBootstrapUntilFile 起脚本进程，轮询等到 waitFile 出现为止；脚本若提前退出
// 视为失败（正常路径它 exec 成 worker 常驻）。返回活着的命令，调用方负责杀。
func runBootstrapUntilFile(t *testing.T, dir, waitFile string, timeout time.Duration) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("sh", filepath.Join(dir, thinBootstrapName))
	if err := cmd.Start(); err != nil {
		t.Fatalf("启动引导脚本失败: %v", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case err := <-exited:
			t.Fatalf("引导脚本在 %s 出现前退出: %v", waitFile, err)
		default:
		}
		if _, err := os.Stat(waitFile); err == nil {
			return cmd
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	t.Fatalf("等待 %s 超时（%s）", waitFile, timeout)
	return nil
}

// assertWorkerRunning 断言脚本进程已经 exec 成 worker（同一 pid，/proc 命令行
// 里出现 worker），这是 pier/nohup 托管继续成立的前提。
func assertWorkerRunning(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", cmd.Process.Pid))
		if err == nil && bytes.Contains(raw, []byte("worker")) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("pid %d 没有变成 worker（exec 语义丢失，pier 的 pid 托管会失效）", cmd.Process.Pid)
}

func stopBootstrap(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	_ = cmd.Process.Kill()
	_, _ = cmd.Process.Wait()
}

// 首次启动：本地没有 worker，脚本应带着节点密钥经网关自取（版本端点 → 整包），
// 解压成可执行的 ./worker 并 exec 启动。参数组装一并用真凭据过一遍：token 里
// 故意带 shell 元字符，证明生成器的引号处理。
func TestThinBootstrapFetchesWorkerOnFirstBoot(t *testing.T) {
	requireBootstrapShell(t)
	trickyToken := `tk'x$1"z\end` // shell 元字符齐全，验证单引号转义
	gw := startFakeNodeGateway(t, trickyToken, thinWorkerBody)
	dir := t.TempDir()
	writeThinBootstrap(t, dir, gw.server.URL, trickyToken)

	cmd := runBootstrapUntilFile(t, dir, filepath.Join(dir, "worker"), 15*time.Second)
	defer stopBootstrap(t, cmd)

	got, err := os.ReadFile(filepath.Join(dir, "worker"))
	if err != nil || !bytes.Equal(got, thinWorkerBody) {
		t.Fatalf("自取的 worker 内容不对: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(dir, "worker")); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("worker 应以 0755 落位: %v %v", fi, err)
	}
	v, d, auth := gw.hits()
	// 首次启动本地没有 worker，脚本径直拉整包、不请求版本端点（没东西可比对）
	if d == 0 {
		t.Fatalf("应下载整包: version=%d download=%d", v, d)
	}
	for _, a := range auth {
		if a != "Bearer "+trickyToken {
			t.Fatalf("Authorization 头不是转义后的密钥: %q", a)
		}
	}
	assertWorkerRunning(t, cmd)
}

// 版本一致：不整包下载，直接启动本地 worker。
func TestThinBootstrapSkipsFetchWhenVersionMatches(t *testing.T) {
	requireBootstrapShell(t)
	gw := startFakeNodeGateway(t, thinTestToken, thinWorkerBody)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "worker"), thinWorkerBody, 0o755); err != nil {
		t.Fatal(err)
	}
	writeThinBootstrap(t, dir, gw.server.URL, thinTestToken)

	cmd := runBootstrapUntilFile(t, dir, filepath.Join(dir, "worker"), 15*time.Second)
	defer stopBootstrap(t, cmd)

	if _, d, _ := gw.hits(); d != 0 {
		t.Fatalf("版本一致时不应下载整包，实际下载 %d 次", d)
	}
	got, err := os.ReadFile(filepath.Join(dir, "worker"))
	if err != nil || !bytes.Equal(got, thinWorkerBody) {
		t.Fatalf("本地 worker 不应被改动: %v", err)
	}
	assertWorkerRunning(t, cmd)
}

// 版本落后：本地 worker 与平台版本不同，应重新自取并替换。（下载到替换在一瞬间
// 完成，不等待瞬态的 .worker.gz，直接轮询替换后的内容。）
func TestThinBootstrapRefreshesStaleWorker(t *testing.T) {
	requireBootstrapShell(t)
	gw := startFakeNodeGateway(t, thinTestToken, thinWorkerBody)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "worker"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeThinBootstrap(t, dir, gw.server.URL, thinTestToken)

	cmd := exec.Command("sh", filepath.Join(dir, thinBootstrapName))
	if err := cmd.Start(); err != nil {
		t.Fatalf("启动引导脚本失败: %v", err)
	}
	var replaced bool
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		got, err := os.ReadFile(filepath.Join(dir, "worker"))
		if err == nil && bytes.Equal(got, thinWorkerBody) {
			replaced = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	stopBootstrap(t, cmd)
	if !replaced {
		t.Fatalf("落后的 worker 应被平台版本替换")
	}
	if _, d, _ := gw.hits(); d == 0 {
		t.Fatal("版本落后时应下载整包")
	}
}

// 平台不可达但本地有 worker：先用本地的启动（可用性优先），落后版本留给
// 连上平台后的心跳自更新校准。
func TestThinBootstrapFallsBackToLocalWhenGatewayDown(t *testing.T) {
	requireBootstrapShell(t)
	dir := t.TempDir()
	local := []byte("#!/bin/sh\nwhile :; do sleep 1; done\n")
	if err := os.WriteFile(filepath.Join(dir, "worker"), local, 0o755); err != nil {
		t.Fatal(err)
	}
	writeThinBootstrap(t, dir, "http://127.0.0.1:1", thinTestToken) // 1 端口不通

	cmd := runBootstrapUntilFile(t, dir, filepath.Join(dir, "worker"), 15*time.Second)
	defer stopBootstrap(t, cmd)
	got, err := os.ReadFile(filepath.Join(dir, "worker"))
	if err != nil || !bytes.Equal(got, local) {
		t.Fatalf("网关不可达时本地 worker 不应被改动: %v", err)
	}
	assertWorkerRunning(t, cmd)
}

// 彻底没有二进制且平台不可达：脚本必须带明确指引失败退出，不能挂着假死。
func TestThinBootstrapExitsWhenNoBinaryAndGatewayDown(t *testing.T) {
	requireBootstrapShell(t)
	dir := t.TempDir()
	writeThinBootstrap(t, dir, "http://127.0.0.1:1", thinTestToken)

	cmd := exec.Command("sh", filepath.Join(dir, thinBootstrapName))
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	done := make(chan error, 1)
	started := time.Now()
	go func() { done <- cmd.Run() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("无二进制且网关不可达时脚本应失败退出，输出:\n%s", out.String())
		}
		if !strings.Contains(out.String(), "worker 二进制不可用") {
			t.Fatalf("失败输出应带排查指引:\n%s", out.String())
		}
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("脚本应在重试几次后退出，30 秒仍在跑")
	}
	if elapsed := time.Since(started); elapsed > 25*time.Second {
		t.Fatalf("重试节奏失控，耗时 %s", elapsed)
	}
}

// 脚本与 pier 服务的形状：瘦安装不含 worker 文件，Argv 跑 sh 引导脚本，
// 引导脚本 0600（内含节点密钥）；完整上传保持原形状。
func TestNewWorkerServiceThinMode(t *testing.T) {
	dir := "/opt/4zreark-worker"
	script := thinBootstrapScript(thinBootstrapInput{dir: dir, platformURL: "https://gw:9443", token: thinTestToken})

	staging := t.TempDir()
	svc, err := newWorkerService(linuxDeployInput{dir: dir, bootstrap: script, configYAML: "node:\n"}, staging)
	if err != nil {
		t.Fatal(err)
	}
	var bootFile, workerFile *deploy.File
	for i := range svc.Files {
		switch svc.Files[i].Remote {
		case thinBootstrapName:
			bootFile = &svc.Files[i]
		case "worker":
			workerFile = &svc.Files[i]
		}
	}
	if workerFile != nil {
		t.Fatal("瘦安装不应上传 worker 二进制")
	}
	if bootFile == nil || bootFile.Mode != thinBootstrapMode {
		t.Fatalf("引导脚本应以 0700 上传（pier 要求 argv[0] 带执行位，内含密钥也只给属主）: %+v", bootFile)
	}
	if fmt.Sprint(svc.Argv) != fmt.Sprint([]string{"./" + thinBootstrapName}) {
		t.Fatalf("Argv 应为 ./bootstrap.sh，得到 %v", svc.Argv)
	}

	full, err := newWorkerService(linuxDeployInput{dir: dir, workerLocal: "/bin/true", configYAML: "node:\n"}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	hasWorker := false
	for _, f := range full.Files {
		if f.Remote == "worker" {
			hasWorker = true
		}
	}
	if !hasWorker || fmt.Sprint(full.Argv) != fmt.Sprint([]string{"./worker"}) {
		t.Fatalf("完整上传的形状不应变化: files=%v argv=%v", full.Files, full.Argv)
	}
}

// 脚本参数必须以单引号安全字面量内联：目录、网关地址、密钥里有 shell 元字符时
// 不改变脚本语义。
func TestThinBootstrapScriptQuotesParameters(t *testing.T) {
	script := thinBootstrapScript(thinBootstrapInput{
		dir:         "/opt/it's a dir",
		platformURL: "https://127.0.0.1:18080",
		token:       "tk'x$1\"z",
	})
	for _, want := range []string{
		"cd " + shellQuote("/opt/it's a dir") + " || exit 1",
		"BASE=" + shellQuote("https://127.0.0.1:18080"),
		"TOKEN=" + shellQuote("tk'x$1\"z"),
		"$BASE/api/node/binary/version",
		"$BASE/api/node/binary",
		"exec ./worker",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("脚本缺少 %q:\n%s", want, script)
		}
	}
}

// 等待上线的轮询：条件就绪立即返回；超时与 ctx 取消都返回 false。
func TestWaitNodeOnlineConverges(t *testing.T) {
	if !waitNodeOnline(context.Background(), func() bool { return true }, time.Millisecond, time.Second) {
		t.Fatal("条件为真应立即返回")
	}
	var n int
	check := func() bool { n++; return n >= 3 }
	if !waitNodeOnline(context.Background(), check, time.Millisecond, time.Second) {
		t.Fatal("轮询后条件为真应返回")
	}
	if n < 3 {
		t.Fatalf("应至少轮询 3 次，实际 %d", n)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	if waitNodeOnline(ctx, func() bool { return false }, 5*time.Millisecond, time.Minute) {
		t.Fatal("ctx 取消应返回 false")
	}
	if waitNodeOnline(context.Background(), func() bool { return false }, time.Millisecond, 30*time.Millisecond) {
		t.Fatal("超时应返回 false")
	}
}

// 二进制托管种子：缺失时用自身二进制 gzip 一份；已有文件不动；非 linux/amd64
// 平台不种子（种出来的必须是 Linux 目标机能跑的 ELF）。
func TestSeedNodeBinaryGzipsSelf(t *testing.T) {
	dir := t.TempDir()
	self := filepath.Join(dir, "platform-self")
	if err := os.WriteFile(self, []byte("fake platform binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "data", "dist", "worker-linux-amd64.gz")

	wrote, err := seedNodeBinary(path, self, true)
	if err != nil || !wrote {
		t.Fatalf("缺失时应种子: wrote=%v err=%v", wrote, err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(zr)
	f.Close()
	if err != nil || string(got) != "fake platform binary" {
		t.Fatalf("托管包内容应是自身二进制的 gzip: %v %q", err, got)
	}

	// 已有托管文件：操作者准备的优先，不覆盖
	if err := os.WriteFile(self, []byte("changed self"), 0o755); err != nil {
		t.Fatal(err)
	}
	wrote, err = seedNodeBinary(path, self, true)
	if err != nil || wrote {
		t.Fatalf("已有托管文件不应重写: wrote=%v err=%v", wrote, err)
	}

	// 非 linux/amd64 平台：不种子
	path2 := filepath.Join(dir, "no-seed", "worker.gz")
	wrote, err = seedNodeBinary(path2, self, false)
	if err != nil || wrote {
		t.Fatalf("非 linux/amd64 不应种子: wrote=%v err=%v", wrote, err)
	}
	if _, err := os.Stat(path2); !os.IsNotExist(err) {
		t.Fatal("不应产出文件")
	}
}

// 版本端点：纯文本返回与 X-Worker-Version 同口径的版本；无托管二进制回 503。
func TestNodeBinaryVersionEndpoint(t *testing.T) {
	dir := t.TempDir()
	gzPath := filepath.Join(dir, "worker-linux-amd64.gz")
	content := []byte("fake worker body")
	f, err := os.Create(gzPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	if _, err := zw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	h := NewNodeBinaryHandler(gzPath)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/node/binary/version", nil)
	h.VersionNode(c)
	if rec.Code != http.StatusOK {
		t.Fatalf("应有版本返回: %d %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("版本端点应回纯文本（引导脚本不依赖 jq）: %q", ct)
	}
	sum := sha256.Sum256(content)
	if body := strings.TrimSpace(rec.Body.String()); body != hex.EncodeToString(sum[:])[:12] {
		t.Fatalf("版本口径应为解压后内容的 sha256 前 12 位: %q", body)
	}

	missing := NewNodeBinaryHandler(filepath.Join(dir, "missing.gz"))
	rec2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(rec2)
	c2.Request = httptest.NewRequest(http.MethodGet, "/api/node/binary/version", nil)
	missing.VersionNode(c2)
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("无托管二进制应回 503: %d", rec2.Code)
	}
}

// 瘦安装全链路（pier 路径）：台账探测 → pier 上传引导配置（无二进制/字典/工具）
// → nohup 拉起引导脚本 → 脚本经假网关自取 → exec 成 worker → 健康检查通过。
func TestDeployLinuxWorkerThinEndToEnd(t *testing.T) {
	requireBootstrapShell(t)
	t.Setenv("ZRE_DATA_DIR", filepath.Join(t.TempDir(), "data"))
	host := startFakeDeployHost(t, false)
	name, port := host.hostPort(t)
	dir := t.TempDir()
	t.Cleanup(func() { stopSandboxWorker(t, dir) })
	gw := startFakeNodeGateway(t, thinTestToken, thinWorkerBody)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	if _, _, err := creds.RecordSSHHostKey(ctx, name, port, false); err != nil {
		t.Fatalf("首次探测应记录指纹: %v", err)
	}
	in := e2eDeployInput(t, name, port, dir)
	in.workerLocal = ""
	in.bootstrap = thinBootstrapScript(thinBootstrapInput{dir: dir, platformURL: gw.server.URL, token: thinTestToken})
	in.caPEM = []byte("e2e-ca")

	st, err := deployLinuxWorker(ctx, in)
	if err != nil {
		t.Fatalf("pier 瘦安装应成功: %v", err)
	}
	if !st.Running || st.Health == nil || !st.Health.OK {
		t.Fatalf("瘦安装应运行且健康: %+v", st)
	}
	if fi, err := os.Stat(filepath.Join(dir, thinBootstrapName)); err != nil || fi.Mode().Perm() != thinBootstrapMode {
		t.Fatalf("引导脚本应以 0700 落位: %v %v", fi, err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "worker")); err != nil || !bytes.Equal(got, thinWorkerBody) {
		t.Fatalf("worker 应由引导脚本自取: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "config", "dicts")); !os.IsNotExist(err) {
		t.Fatal("瘦安装不应上传字典")
	}
	if _, err := os.Stat(filepath.Join(dir, "tools")); !os.IsNotExist(err) {
		t.Fatal("瘦安装不应上传托管工具")
	}
	if _, d, auth := gw.hits(); d == 0 || len(auth) == 0 || auth[0] != "Bearer "+thinTestToken {
		t.Fatalf("目标机应带节点密钥自取: download=%d auth=%v", d, auth)
	}
	stopSandboxWorker(t, dir)
}

// 瘦安装回退路径：目标机只开 keyboard-interactive、pier 认证过不去，改沿本请求
// 的 SSH 会话走 SFTP——同样只传引导配置，worker 由脚本自取。
func TestDeployLinuxLegacyThinForKeyboardInteractive(t *testing.T) {
	requireBootstrapShell(t)
	t.Setenv("ZRE_DATA_DIR", filepath.Join(t.TempDir(), "data"))
	host := startFakeDeployHost(t, true)
	name, port := host.hostPort(t)
	dir := t.TempDir()
	t.Cleanup(func() {
		if raw, err := os.ReadFile(filepath.Join(dir, "worker.pid")); err == nil {
			if pid, _ := strconv.Atoi(strings.TrimSpace(string(raw))); pid > 0 && processAlive(pid) {
				_ = exec.Command("kill", "-9", strconv.Itoa(pid)).Run()
			}
		}
	})
	gw := startFakeNodeGateway(t, thinTestToken, thinWorkerBody)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	auth, err := sshAuthMethods(fakeHostPassword, "", "")
	if err != nil {
		t.Fatal(err)
	}
	cb, _, err := creds.SSHHostKeyCallback(name, port, false)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ssh.Dial("tcp", net.JoinHostPort(name, strconv.Itoa(port)), &ssh.ClientConfig{
		User: "root", Auth: auth, HostKeyCallback: cb, Timeout: 15 * time.Second,
	})
	if err != nil {
		t.Fatalf("带 keyboard-interactive 回退的拨号应成功: %v", err)
	}
	defer client.Close()

	in := e2eDeployInput(t, name, port, dir)
	in.workerLocal = ""
	in.bootstrap = thinBootstrapScript(thinBootstrapInput{dir: dir, platformURL: gw.server.URL, token: thinTestToken})
	in.caPEM = []byte("e2e-ca")
	out, err := deployLinuxLegacy(ctx, client, in)
	if err != nil {
		t.Fatalf("瘦安装回退路径应成功: %v", err)
	}
	if !strings.Contains(out, "WORKER_STARTED") {
		t.Fatalf("回退路径的输出应含 WORKER_STARTED:\n%s", out)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "worker")); err != nil || !bytes.Equal(got, thinWorkerBody) {
		t.Fatalf("worker 应由引导脚本自取: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "config", "dicts")); !os.IsNotExist(err) {
		t.Fatal("瘦安装回退路径不应上传字典")
	}
}

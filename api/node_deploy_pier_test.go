package api

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zatom/ops"
	"github.com/c1ayooo/4zreark/internal/creds"
	"github.com/c1ayooo/4zrouter/pier/deploy"
)

// worker 描述成 pier 的服务后要过 pier 自己的校验（Service.Validate）：三个文件、
// 执行位、nohup 托管、pid 存活作为健康检查。配置文件（含节点密钥）暂存时就是 0600。
func TestWorkerServiceDescribesPierDeployment(t *testing.T) {
	root := t.TempDir()
	worker := filepath.Join(root, "worker")
	if err := os.WriteFile(worker, []byte("#!/bin/sh\nwhile :; do sleep 1; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	staging := t.TempDir()
	in := linuxDeployInput{
		dir:         "/opt/4zreark-worker",
		workerLocal: worker,
		configYAML:  "node:\n  role: worker\n  token: secret-token\n",
		caPEM:       []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"),
	}
	svc, err := newWorkerService(in, staging)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Validate(); err != nil {
		t.Fatalf("pier 的服务校验应通过: %v", err)
	}
	if svc.Name != workerServiceName || svc.Dir != in.dir || svc.Manage != deploy.ManageNohup || svc.Restart != deploy.RestartAlways {
		t.Fatalf("服务描述不对: %+v", svc)
	}
	if len(svc.Argv) != 1 || svc.Argv[0] != "./worker" {
		t.Fatalf("worker 不带参数启动，得到 %q", svc.Argv)
	}
	want := map[string]fs.FileMode{"worker": 0o755, "config/config.yaml": 0o600, "config/node-gateway.crt": 0o644}
	if len(svc.Files) != len(want) {
		t.Fatalf("应有 %d 个文件，得到 %+v", len(want), svc.Files)
	}
	for _, f := range svc.Files {
		if m, ok := want[f.Remote]; !ok || m != f.Mode || strings.TrimSpace(f.Local) == "" {
			t.Fatalf("文件 %s 的描述不对（模式 %o，本地来源 %q）", f.Remote, f.Mode, f.Local)
		}
		if st, err := os.Stat(f.Local); err != nil || st.IsDir() {
			t.Fatalf("文件 %s 的本地来源应已物化到暂存目录: %v", f.Remote, err)
		}
	}
	if svc.Health == nil || svc.Health.TCP != "" || svc.Health.HTTP != "" || svc.Health.Wait != 20*time.Second {
		t.Fatalf("健康检查应是一天 20 秒内的命令检查: %+v", svc.Health)
	}
	if !strings.Contains(svc.Health.Exec, workerPidFile(in.dir)) {
		t.Fatalf("健康检查应盯着 pier 的 pid 文件 %s，得到 %q", workerPidFile(in.dir), svc.Health.Exec)
	}
	// 暂存的节点配置带节点密钥：权限 0600、内容原样
	cfgPath := filepath.Join(staging, "config.yaml")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != in.configYAML {
		t.Fatalf("暂存配置内容不对:\n%s", raw)
	}
	if fi, _ := os.Stat(cfgPath); fi.Mode().Perm() != 0o600 {
		t.Fatalf("含节点密钥的暂存配置应为 0600，得到 %o", fi.Mode().Perm())
	}

	// 没有网关证书时只推两个文件
	svc, err = newWorkerService(linuxDeployInput{dir: in.dir, workerLocal: worker, configYAML: in.configYAML}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(svc.Files) != 2 {
		t.Fatalf("无证书时应只有 worker 与配置两个文件，得到 %+v", svc.Files)
	}
}

// pier 的部署状态翻成给操作者看的文本，占响应的 output 字段：起没起、托管方式、
// 上传了几个文件、健康检查结论，首次信任的主机指纹要回显供核对。
func TestDescribeDeployStatus(t *testing.T) {
	st := deploy.Status{
		Running: true, OS: "linux", Arch: "amd64", Mode: "nohup", PID: 4242,
		Restarted: true,
		Files:     []deploy.FileStatus{{Remote: "worker", Uploaded: true}, {Remote: "config/config.yaml"}},
		Health:    &deploy.HealthResult{OK: true},
	}
	out := describeDeployStatus(st, "SHA256:first-trust", true)
	for _, want := range []string{"WORKER_STARTED", "linux/amd64", "nohup", "pid 4242", "文件 2 个，本次上传 1 个", "文件有更新，服务已重启", "健康检查通过", "SHA256:first-trust"} {
		if !strings.Contains(out, want) {
			t.Fatalf("输出应含 %q:\n%s", want, out)
		}
	}
	if desc := describeDeployStatus(st, "SHA256:again", false); strings.Contains(desc, "SHA256:again") {
		t.Fatalf("非首次信任不必回显指纹:\n%s", desc)
	}

	st.Running, st.Restarted, st.PID = false, false, 0
	st.Health = &deploy.HealthResult{OK: false, Detail: "退出码 1"}
	out = describeDeployStatus(st, "", false)
	for _, want := range []string{"WORKER_FAILED", "文件无更新，沿用已在运行的实例", "健康检查未通过：退出码 1"} {
		if !strings.Contains(out, want) {
			t.Fatalf("输出应含 %q:\n%s", want, out)
		}
	}
}

// pier/ops 的错误分类翻成带下一步指引的中文提示；库的「ops: 」内部前缀不带给操作者。
func TestDeployErrorGuidesOperator(t *testing.T) {
	cred := fmt.Errorf("连接 root@10.0.0.9: %w: ssh: unable to authenticate, attempted methods [none password]", ops.ErrCredential)
	if got := deployError(cred, "-----BEGIN"); !strings.Contains(got, "私钥") || !strings.Contains(got, "authorized_keys") {
		t.Fatalf("私钥被拒应指向私钥排查: %q", got)
	}
	if got := deployError(cred, "  "); !strings.Contains(got, "口令") || strings.Contains(got, "ops: ") {
		t.Fatalf("口令被拒应指向口令与私钥替代，且不带 ops: 前缀: %q", got)
	}
	changed := fmt.Errorf("探测 10.0.0.9:22 的主机指纹: %w：记录 SHA256:a，实际 SHA256:b", ops.ErrHostKeyChanged)
	if got := deployError(changed, ""); !strings.Contains(got, "overwrite_fingerprint") || strings.Contains(got, "ops: ") {
		t.Fatalf("指纹变化应指向 overwrite_fingerprint: %q", got)
	}
	dial := fmt.Errorf("连接 root@10.0.0.9: %w: 10.0.0.9:22: dial tcp: connection refused", ops.ErrDial)
	if got := deployError(dial, ""); !strings.HasPrefix(got, "SSH 连接失败: ") || !strings.Contains(got, "10.0.0.9:22") || strings.Contains(got, "ops: ") {
		t.Fatalf("拨号失败应归为 SSH 连接失败: %q", got)
	}
	plain := errors.New("识别主机：主机是 Darwin，部署只支持 Linux")
	if got := deployError(plain, ""); got != plain.Error() {
		t.Fatalf("未分类的错误原样透出: %q", got)
	}
}

// 指纹探测阶段的错误分类：指纹不匹配与校验错误自带指引原样透出；握手失败归为连接
// 失败；台账读写失败不冒充连接问题。
func TestHostTrustErrorClassification(t *testing.T) {
	mismatch := fmt.Errorf("%w（10.0.0.9:22）：已记录 SHA256:a，本次 SHA256:b。主机重装确认后用 overwrite 选项替换指纹", creds.ErrHostKeyMismatch)
	if got := hostTrustError(mismatch); got != mismatch.Error() {
		t.Fatalf("指纹不匹配应原样透出: %q", got)
	}
	invalid := fmt.Errorf("SSH 主机 10.0.0.9:22 的连接信息无效: %w", &ops.FieldError{Field: "host", Reason: "不能是空白"})
	if got := hostTrustError(invalid); strings.Contains(got, "ops: ") || strings.Contains(got, "SSH 连接失败") || !strings.Contains(got, "不能是空白") {
		t.Fatalf("校验错误应原样透出且去掉 ops: 前缀: %q", got)
	}
	handshake := fmt.Errorf("%w: ssh: handshake failed: EOF", ops.ErrCredential)
	if got := hostTrustError(handshake); !strings.HasPrefix(got, "SSH 连接失败: ") || !strings.Contains(got, "ssh: handshake failed: EOF") || strings.Contains(got, "ops: ") {
		t.Fatalf("握手失败应归为 SSH 连接失败: %q", got)
	}
	dial := fmt.Errorf("SSH 连接失败: %w: 10.0.0.9:22: dial tcp 10.0.0.9:22: connect: connection refused", ops.ErrDial)
	if got := hostTrustError(dial); !strings.HasPrefix(got, "SSH 连接失败: ") || !strings.Contains(got, "connection refused") || strings.Contains(got, "ops: ") {
		t.Fatalf("拨号失败应保留连接失败的措辞: %q", got)
	}
	ledger := errors.New("写入 known-hosts 失败: open data/ssh_known_hosts.json.tmp: no space left on device")
	if got := hostTrustError(ledger); got != ledger.Error() {
		t.Fatalf("台账写失败不该说成连不上: %q", got)
	}
}

// 回退到旧路径的判定：只有口令认证 ＋ pier 报握手/认证失败才回退。私钥被拒、拨号
// 失败、指纹问题换条连接也一样，不回退。
func TestLegacyAuthFallbackDecision(t *testing.T) {
	cred := fmt.Errorf("连接 root@h: %w", ops.ErrCredential)
	if !legacyAuthFallback(cred, "") || !legacyAuthFallback(cred, "   ") {
		t.Fatalf("口令认证被拒应回退")
	}
	if legacyAuthFallback(cred, "-----BEGIN OPENSSH PRIVATE KEY-----") {
		t.Fatalf("私钥认证被拒不回退")
	}
	if legacyAuthFallback(fmt.Errorf("%w: refused", ops.ErrDial), "") || legacyAuthFallback(errors.New("别的"), "") || legacyAuthFallback(nil, "") {
		t.Fatalf("非认证失败不应回退")
	}
}

// 停进程的 shell（回退与旧实例清理共用）：pid 文件点名的进程被停、pid 文件删除；
// 目录或 pid 文件不存在时静默成功（幂等）。在真实 shell 里跑。
func TestWorkerStopCommandEndsPidFileProcess(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("在真实 shell 里跑 sh 片段")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "worker"), []byte("#!/bin/sh\nwhile :; do sleep 1; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("sh", "-c", "cd "+shellQuote(dir)+" && (nohup ./worker >/dev/null 2>&1 & echo $! > worker.pid)").CombinedOutput()
	if err != nil {
		t.Fatalf("起假 worker: %v %s", err, out)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "worker.pid"))
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
	if pid <= 0 || !processAlive(pid) {
		t.Fatalf("假 worker 应在跑: pid=%d", pid)
	}
	t.Cleanup(func() {
		if processAlive(pid) {
			_ = exec.Command("kill", "-9", strconv.Itoa(pid)).Run()
		}
	})

	start := time.Now()
	if out, err := exec.Command("sh", "-c", workerStopCommand(dir, "worker.pid")).CombinedOutput(); err != nil {
		t.Fatalf("停进程命令失败: %v %s", err, out)
	}
	if processAlive(pid) {
		t.Fatalf("pid 文件点名的进程应被停掉")
	}
	if time.Since(start) > 4*time.Second {
		t.Fatalf("TERM 能停下时不该等到 KILL，实际 %s", time.Since(start))
	}
	if _, err := os.Stat(filepath.Join(dir, "worker.pid")); !os.IsNotExist(err) {
		t.Fatalf("pid 文件应删除: %v", err)
	}
	// 幂等：再跑一次、换个不存在的目录，都静默成功
	for _, cmd := range []string{workerStopCommand(dir, "worker.pid"), workerStopCommand(filepath.Join(dir, "nope"), ".zreark-worker.pid")} {
		if out, err := exec.Command("sh", "-c", cmd).CombinedOutput(); err != nil {
			t.Fatalf("没有进程可停时应成功: %v %s", err, out)
		}
	}
}

// 回退路径的启动命令（pier 之前的那条）：nohup 起 worker、进程号记进 worker.pid，起来
// 2 秒后还在回 WORKER_STARTED，否则回 WORKER_FAILED 与日志尾部。
func TestLinuxStartCommandReportsStartedOrFailed(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("在真实 shell 里跑 sh 片段")
	}
	for _, tc := range []struct {
		name, script, want string
	}{
		{"常驻", "#!/bin/sh\nwhile :; do sleep 1; done\n", "WORKER_STARTED"},
		{"秒退", "#!/bin/sh\necho boom\nexit 3\n", "WORKER_FAILED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "worker"), []byte(tc.script), 0o644); err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command("sh", "-c", linuxStartCommand(dir)).CombinedOutput()
			if err != nil {
				t.Fatalf("启动命令本身应成功退出（结论在输出里）: %v %s", err, out)
			}
			if !strings.Contains(string(out), tc.want) {
				t.Fatalf("输出应含 %s:\n%s", tc.want, out)
			}
			raw, err := os.ReadFile(filepath.Join(dir, "worker.pid"))
			if err != nil {
				t.Fatalf("进程号应记进 worker.pid: %v", err)
			}
			pid, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
			t.Cleanup(func() {
				if processAlive(pid) {
					_ = exec.Command("kill", "-9", strconv.Itoa(pid)).Run()
				}
			})
			if tc.want == "WORKER_STARTED" && (pid <= 0 || !processAlive(pid)) {
				t.Fatalf("常驻的 worker 应还在跑: pid=%d", pid)
			}
			if tc.want == "WORKER_FAILED" && (processAlive(pid) || !strings.Contains(string(out), "boom")) {
				t.Fatalf("秒退的 worker 应已退出且日志尾部可见: pid=%d\n%s", pid, out)
			}
		})
	}
}

package kernel

// 模板仓（4zrecon-template）同步：包 4zrecon/source.Manager，按 commit 从
// GitHub 拉模板仓 tarball，校验通过后原子换入本地 tree/。校验回调接
// template.Validate（error 阻断，硬规则 9）；token 经 kernel.GithubToken()
// 解析，只进 HTTP Header，不进 URL 与日志（source.Manager 的既定行为）。

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/c1ayooo/4zrecon/source"
	"github.com/c1ayooo/4zrecon/template"
)

// DefaultTemplateRoot 返回模板仓本地同步根：ZRE_TEMPLATE_DIR 覆盖，默认
// data/recon——与 4zrecon CLI 的 --root ./data/recon 同布局
// （root/state.json 清单 + root/tree/ 生效模板树）。
func DefaultTemplateRoot() string {
	if p := strings.TrimSpace(os.Getenv("ZRE_TEMPLATE_DIR")); p != "" {
		return p
	}
	return filepath.Join("data", "recon")
}

// TemplateNucleiDirPath 模板仓镜像的 nuclei/ 目录路径（不判存在）——
// 官方 nuclei-templates 的镜像随模板仓统一同步（替代 projectdiscovery 直连）。
func TemplateNucleiDirPath() string {
	return filepath.Join(DefaultTemplateRoot(), "tree", "nuclei")
}

// TemplateNucleiDir 模板仓镜像的 nuclei/ 目录：存在且非空时返回路径，
// 否则返回空串（调用方回退遗留目录）。
func TemplateNucleiDir() string {
	p := TemplateNucleiDirPath()
	if entries, err := os.ReadDir(p); err == nil && len(entries) > 0 {
		return p
	}
	return ""
}

// NewTemplateSync 建 source.Manager（契约 §C.0 入口）。validate 固定接
// template.Validate 包装；audit 由调用方注入（装配层用它写 operation_logs，
// internal 层按 §4.3 不 import repo，所以传 nil = 不审计——Manager 自己也
// 接受 nil audit）。
func NewTemplateSync(ctx context.Context, root string, audit func(action, note string) error) (*source.Manager, error) {
	mgr, err := source.New(ctx, root, validateTemplateTree, audit)
	if err != nil {
		return nil, fmt.Errorf("初始化模板仓同步失败: %w", err)
	}
	return mgr, nil
}

// validateTemplateTree 是换入前的守门（硬规则 9：校验守门不可绕过）。
// template.Validate 的 error（目录缺失/解析失败）与 Report.Errors（结构、
// 绑定问题）都阻断整趟同步，旧树保持可用。
func validateTemplateTree(dir string) error {
	rep, err := template.Validate(dir, template.Options{Bindings: true})
	if err != nil {
		return err
	}
	if rep.Blocking() {
		msgs := rep.Errors
		if len(msgs) > 5 {
			msgs = append(msgs[:5], fmt.Sprintf("…共 %d 条", len(rep.Errors)))
		}
		return fmt.Errorf("模板校验发现 %d 个阻断错误: %s", len(rep.Errors), strings.Join(msgs, "; "))
	}
	return nil
}

// TemplateSyncConfig 组装一趟同步的配置（契约 §C.0）。token 只进 HTTP
// Header；proxy 走 outbound.ProxyURLFor("intel") 的返回值（空 = 直连）。
func TemplateSyncConfig(repo, ref, token, proxy string, interval time.Duration, force bool) source.Config {
	return source.Config{
		Repo:     repo,
		Ref:      ref,
		Token:    token,
		Proxy:    proxy,
		Interval: interval,
		Force:    force,
	}
}

// TemplateRunner 驱动 source.Manager 的自动轮询（mgr.Run 需要 own 一个
// 协程，这里给 main.go 一个 Start/Stop 的挂点）。cfg 每拍重新求值——
// token 换了、间隔改了，下一拍生效，无需重启。
type TemplateRunner struct {
	mgr    *source.Manager
	cfg    func() source.Config
	cancel context.CancelFunc
	done   chan struct{}
}

// StartTemplateSync 启动自动轮询。manager 的 ctx（NewTemplateSync 传入的）
// 决定一趟同步的可取消性，这里只负责节拍循环。
func StartTemplateSync(mgr *source.Manager, cfg func() source.Config) *TemplateRunner {
	ctx, cancel := context.WithCancel(context.Background())
	r := &TemplateRunner{mgr: mgr, cfg: cfg, cancel: cancel, done: make(chan struct{})}
	goSafe("kernel-template-sync", func() {
		defer close(r.done)
		mgr.Run(ctx, cfg)
	})
	return r
}

// Stop 停轮询并取消进行中的一趟（如果有），等待退出。挂进优雅停机链。
func (r *TemplateRunner) Stop() {
	r.cancel()
	// mgr.Run 只管节拍；进行中的一趟挂在 Manager 自身的 ctx 上，单独取消。
	r.mgr.Cancel()
	<-r.done
}

// Manager 暴露底层管理器：手动 Sync / Rollback / Status 用。
func (r *TemplateRunner) Manager() *source.Manager { return r.mgr }

// TemplateSyncCfgFunc 返回每拍重新求值的同步配置闭包（main 装配用：让 main
// 不必 import 4zrecon/source——kernel 是唯一允许 import 4zrecon 的包）。
func TemplateSyncCfgFunc(repo, ref, token, proxy string, interval time.Duration, force bool) func() source.Config {
	return func() source.Config {
		return TemplateSyncConfig(repo, ref, token, proxy, interval, force)
	}
}

// TemplateSyncCfgDynamic 同 TemplateSyncCfgFunc，但 interval 每拍重新求值——
// 同步间隔走设置键热调（main 传读取函数，默认值兜底），改配置下一拍生效。
func TemplateSyncCfgDynamic(repo, ref, token, proxy string, interval func() time.Duration, force bool) func() source.Config {
	return func() source.Config {
		return TemplateSyncConfig(repo, ref, token, proxy, interval(), force)
	}
}

// SyncStatusView Manager 实时状态的纯数据投影（main 装配层转 service 视图用，
// 不把 4zrecon/source 类型泄出 kernel）。
type SyncStatusView struct {
	Running             bool
	Phase               string
	Commit              string
	PreviousCommit      string
	SyncedAt            time.Time
	LastCheckAt         time.Time
	ConsecutiveFailures int
	StateError          string
}

// ManagerStatusView 读管理器实时状态并投影。
func ManagerStatusView(mgr *source.Manager) SyncStatusView {
	st := mgr.Status()
	state := st.State
	return SyncStatusView{
		Running:             st.Running,
		Phase:               st.Phase,
		Commit:              state.Commit,
		PreviousCommit:      state.PreviousCommit,
		SyncedAt:            state.SyncedAt,
		LastCheckAt:         state.LastCheckAt,
		ConsecutiveFailures: state.ConsecutiveFailures,
		StateError:          st.StateError,
	}
}

// ManagerIsRunning 管理器是否有一趟在跑。
func ManagerIsRunning(mgr *source.Manager) bool { return mgr.Status().Running }

// ManagerForceSync 立即强制一趟（忽略 head 相同短路，手动修复/手动同步用）。
// 阻塞到趟结束；rollback 传当前生效 commit（换树失败回退到它）。token 现取。
func ManagerForceSync(ctx context.Context, mgr *source.Manager, repo, ref, token, proxy, rollback string) error {
	// ctx 只做取消闸：SyncWait 本身不带 ctx（内核签名），取消走 mgr.Cancel
	// 由 Stop 链负责；这里靠 ctx.Done 提前返回「已取消」。
	cfg := TemplateSyncConfig(repo, ref, token, proxy, 0, true)
	done := make(chan error, 1)
	go func() {
		_, err := mgr.SyncWait(cfg, rollback)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		mgr.Cancel()
		return ctx.Err()
	}
}

// WatchTemplateSync 轮询同步状态，commit 变化即触发 onChange（首次同步完成、
// 以及启动时本地已有旧树，都会触发一次；幂等由消费方的哈希守卫保证）。
// 阻塞在独立协程直到 stop 关闭；onChange 在该协程内串行执行，耗时操作请
// 自行异步化。commit 为空（从未同步成功）不触发。
func WatchTemplateSync(mgr *source.Manager, onChange func(commit string), pollEvery time.Duration, stop <-chan struct{}) {
	if onChange == nil {
		return
	}
	if pollEvery <= 0 {
		pollEvery = 30 * time.Second
	}
	goSafe("kernel-template-watch", func() {
		last := ""
		ticker := time.NewTicker(pollEvery)
		defer ticker.Stop()
		fire := func() {
			st := mgr.Status()
			if st.StateError != "" || st.State.Commit == "" || st.State.Commit == last {
				return
			}
			last = st.State.Commit
			onChange(st.State.Commit)
		}
		fire()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				fire()
			}
		}
	})
}

// LogTokenState 打 token 配置状态日志（只打"已配置 / 未配置"，不打值——
// 硬规则 6 与 AGENTS §7.3-12）。装配时调用一次即可。
func LogTokenState() {
	if GithubToken() == "" {
		log.Printf("[kernel] GitHub token 未配置（ZRE_GITHUB_TOKEN 或 ~/.config/4zrecon/github.env 的 GH_TOKEN）")
		return
	}
	log.Printf("[kernel] GitHub token 已配置")
}

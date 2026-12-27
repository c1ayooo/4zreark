package service

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/repo"
)

// 平台本体自更新（Web 进程从 GitHub Release 拉取新版本）：
// 检测（GET /system/version，内存缓存 10 分钟）→ 下载 tar.gz（字节级进度）→
// sha256 对校验 → 解出 server 二进制 → 备份旧文件 → 原子替换 → 延迟退出
// （supervise 循环会把新版本拉起来）。

const githubRepo = "c1ayooo/4zreark"

type ghRelease struct {
	TagName     string    `json:"tag_name"`
	PublishedAt time.Time `json:"published_at"`
	HtmlURL     string    `json:"html_url"`
	Body        string    `json:"body"`
	Assets      []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
		Size               int64  `json:"size"`
	} `json:"assets"`
}

type UpdateStage string

const (
	UpdateIdle        UpdateStage = "idle"
	UpdateChecking    UpdateStage = "checking"
	UpdateDownloading UpdateStage = "downloading"
	UpdateVerifying   UpdateStage = "verifying"
	UpdateReplacing   UpdateStage = "replacing"
	UpdateRestarting  UpdateStage = "restarting"
	UpdateDone        UpdateStage = "done"
	UpdateError       UpdateStage = "error"
)

type UpdateState struct {
	Stage         UpdateStage `json:"stage"`
	Percent       float64     `json:"percent"`
	Downloaded    int64       `json:"downloaded"`
	Total         int64       `json:"total"`
	TargetVersion string      `json:"target_version"`
	Error         string      `json:"error"`
	StartedAt     string      `json:"started_at"`
}

var (
	updateMu       sync.Mutex
	updateState    = UpdateState{Stage: UpdateIdle}
	updateGen      uint64 // updateMu 保护的触发代数：KV 校验拒绝触发后按代数回滚，防误滚后来触发的状态位
	latestCacheMu  sync.RWMutex
	latestCache    *ghRelease
	latestCacheAt  time.Time
	latestCacheErr string
)

// VersionInfo 版本检测结果。
type VersionInfo struct {
	Current     string `json:"current"`
	Latest      string `json:"latest,omitempty"`
	HasUpdate   bool   `json:"has_update"`
	PublishedAt string `json:"published_at,omitempty"`
	ReleaseURL  string `json:"release_url,omitempty"`
	Notes       string `json:"notes,omitempty"`
	AssetSize   int64  `json:"asset_size,omitempty"`
	Error       string `json:"error,omitempty"`
}

// compareVersion 比较语义化版本（v 前缀可省）：>0 表示 a 更新。
func compareVersion(a, b string) int {
	num := func(s string) []int {
		s = strings.TrimPrefix(strings.TrimSpace(s), "v")
		parts := strings.Split(s, ".")
		out := make([]int, 0, 3)
		for _, p := range parts {
			n, _ := strconv.Atoi(strings.TrimSpace(p))
			out = append(out, n)
		}
		return out
	}
	av, bv := num(a), num(b)
	for i := 0; i < 3; i++ {
		var x, y int
		if i < len(av) {
			x = av[i]
		}
		if i < len(bv) {
			y = bv[i]
		}
		if x != y {
			if x > y {
				return 1
			}
			return -1
		}
	}
	return 0
}

// updateHTTPClient GitHub 资产下载/检测统一客户端：强制直连（理由见 ghGet）。
func updateHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Proxy: nil, ForceAttemptHTTP2: true},
	}
}

// ghGet 带「直连 ↔ 出网代理」交替重试的 GET（GitHub 直连被间歇性干扰是常态：
// 直连 EOF/超时、代理出口 403 限流，三条路里总有一条通）。
func ghGet(ctx context.Context, url string, attempts int) (*http.Response, error) {
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * 2 * time.Second):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		// 显式 Proxy: nil 强制直连——服务进程继承了 https_proxy 环境变量指向的
		// 本地代理（7897），实测其对 Go 的 TLS CONNECT 稳定 EOF，直连反而 200。
		// 不可改回默认 transport，否则会掉进坏代理。
		resp, err := updateHTTPClient(20 * time.Second).Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
			lastErr = fmt.Errorf("GitHub 返回 %d（出口 IP 限流）", resp.StatusCode)
			io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			continue
		}
		return resp, nil
	}
	return nil, lastErr
}

func fetchLatestRelease(ctx context.Context) (*ghRelease, error) {
	resp, err := ghGet(ctx, "https://api.github.com/repos/"+githubRepo+"/releases/latest", 3)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var rel ghRelease
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, err
	}
	return &rel, nil
}

// CheckVersion 检测 GitHub 是否有更高版本（结果缓存 10 分钟）。
// 刷新在锁外进行（double-check）：持锁出网时 GitHub 一慢，所有并发 version
// 查询都会在锁上排队；出网用独立超时 ctx，不用触发本次刷新的请求 ctx——
// 客户端断开不该取消对其他请求也生效的缓存刷新。
func CheckVersion(ctx context.Context) *VersionInfo {
	info := &VersionInfo{Current: AppVersion}

	latestCacheMu.RLock()
	cache, cacheAt := latestCache, latestCacheAt
	cacheErr := latestCacheErr
	latestCacheMu.RUnlock()

	fresh := time.Since(cacheAt) < 10*time.Minute
	if !fresh {
		latestCacheMu.Lock()
		if time.Since(latestCacheAt) >= 10*time.Minute {
			fetchCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			rel, err := fetchLatestRelease(fetchCtx)
			cancel()
			latestCache, latestCacheAt, latestCacheErr = rel, time.Now(), ""
			if err != nil {
				latestCacheErr = err.Error()
				rel = nil
			}
		}
		cache, cacheErr = latestCache, latestCacheErr
		latestCacheMu.Unlock()
	}

	if cache == nil {
		info.Error = cacheErr
		if AppVersion == "dev" {
			info.HasUpdate = false
		}
		return info
	}

	info.Latest = cache.TagName
	info.PublishedAt = cache.PublishedAt.Format("2006-01-02 15:04")
	info.ReleaseURL = cache.HtmlURL
	info.Notes = cache.Body
	if AppVersion == "dev" || compareVersion(cache.TagName, AppVersion) > 0 {
		info.HasUpdate = true
	}
	for _, a := range cache.Assets {
		if strings.Contains(a.Name, "linux_"+runtime.GOARCH+".tar.gz") {
			info.AssetSize = a.Size
			break
		}
	}
	return info
}

// GetUpdateState 当前更新进度（前端轮询）。
func GetUpdateState() UpdateState {
	updateMu.Lock()
	defer updateMu.Unlock()
	return updateState
}

func setUpdateState(stage UpdateStage, percent float64, downloaded, total int64, target, errMsg string) {
	updateMu.Lock()
	defer updateMu.Unlock()
	updateState = UpdateState{
		Stage: stage, Percent: percent, Downloaded: downloaded, Total: total,
		TargetVersion: target, Error: errMsg,
		StartedAt: updateState.StartedAt,
	}
	if updateState.StartedAt == "" {
		updateState.StartedAt = time.Now().Format("2006-01-02 15:04:05")
	}
}

// ---------------------------------------------------------------------------
// 更新互斥：进程内 CAS（updateMu 保护下的 stage 比较-置换）＋ 维护互斥位
// （maintenanceMu，与备份/恢复互斥，见 backup_service.go）＋ app_settings KV 标记。
// 进程内 CAS 是真正的互斥位；KV 标记记录实例标识 + started_at，负责跨进程实例
// 拒绝与进程异常死亡后的残留清理。
// ---------------------------------------------------------------------------

// updateMarkerKey 是「更新进行中」KV 标记在 app_settings 里的键。
const updateMarkerKey = "system.updating"

// updateMarkerTTL 是残留标记的过期时长。自更新整体硬上限 45 分钟（runSelfUpdate
// 的 ctx 超时），取 60 分钟兜底：正常完成/失败都会在退出前主动清标记，只有
// kill -9 / 断电等非正常退出才会留下按 TTL 过期的残留。
const updateMarkerTTL = 60 * time.Minute

// ErrUpdateInProgress 表示已有一个更新在途（本进程或另一实例）。处理器把它映射为
// 真实 HTTP 409——见 api/system_update_handler.go 的取舍注释。
var ErrUpdateInProgress = errors.New("更新已在进行中")

// updateMarker 是 KV 标记体。Instance 是写标记进程的实例标识（updateInstanceID），
// StartedAt 用 UTC RFC3339，只用于过期判定与提示展示。
type updateMarker struct {
	Instance  string `json:"instance"`
	StartedAt string `json:"started_at"`
	Version   string `json:"version,omitempty"`
}

// updateProcStart 是本进程的启动时刻，包初始化即定格、存活期内不变。
var updateProcStart = time.Now()

// updateInstanceID 是本进程的实例标识：节点 ID（config 加载前为空时退主机名）
// ＋ 进程启动时间戳（纳秒精度，同机同秒启动的两个进程也不会撞）。启动即定、
// 存活期内不变，取代 pid 做标记归属判定——容器里两个实例的 pid 都是 1，按 pid
// 判「同进程」会把另一实例的在途标记当残留清掉，跨实例互斥失效。
var updateInstanceID = sync.OnceValue(func() string {
	node := ""
	if cfg := config.Loaded(); cfg != nil {
		node = strings.TrimSpace(cfg.Node.ID)
	}
	if node == "" {
		if host, herr := os.Hostname(); herr == nil {
			node = "host:" + host
		}
	}
	return node + "@" + updateProcStart.UTC().Format(time.RFC3339Nano)
})

// readUpdateMarker 读 KV 标记；无标记返回 (nil, nil)。数据层不可用时不报错
// （KV 只是第二道保险，不可用它不阻塞触发，退化为仅进程内 CAS）。
func readUpdateMarker(ctx context.Context) (*updateMarker, error) {
	r := repo.Default()
	if r == nil || r.Pool() == nil {
		return nil, nil
	}
	var m updateMarker
	found, err := r.Settings().Get(ctx, updateMarkerKey, &m)
	if err != nil || !found {
		return nil, err
	}
	return &m, nil
}

// writeUpdateMarker 写 KV 标记（尽力而为：失败只记日志，进程内 CAS 兜底）。
func writeUpdateMarker(ctx context.Context, targetVersion string) {
	r := repo.Default()
	if r == nil || r.Pool() == nil {
		return
	}
	m := updateMarker{
		Instance:  updateInstanceID(),
		StartedAt: time.Now().UTC().Format(time.RFC3339),
		Version:   targetVersion,
	}
	if err := r.Settings().Set(ctx, updateMarkerKey, m); err != nil {
		log.Printf("[self-update] 写更新互斥标记失败（继续，仅进程内互斥生效）: %v", err)
	}
}

// clearUpdateMarker 清 KV 标记（尽力而为，完成/失败/残留清理共用）。
func clearUpdateMarker(ctx context.Context) {
	r := repo.Default()
	if r == nil || r.Pool() == nil {
		return
	}
	if err := r.Settings().Delete(ctx, updateMarkerKey); err != nil {
		log.Printf("[self-update] 清除更新互斥标记失败: %v", err)
	}
}

// isMarkerResidue 判断 KV 标记是否为可清理的残留：
//   - 实例标识相同：调用方刚赢下进程内 CAS——即「实例标识相同且本进程 stage
//     空闲」——本进程没有在途更新，同实例标记只可能是上次失败退出时
//     clearUpdateMarker 没清掉的残迹（新进程启动时间戳不同，不会被认成同实例）；
//   - 实例不同但已超过 TTL：写标记的实例早已死亡（正常退出会主动清标记）；
//   - 时间戳损坏：按残留处理，保证标记总能自愈。
//
// 实例不同且未过期 → 不是残留，视为另一实例可能在途，触发侧据此返回 409。异实例
// 只按 TTL 清理，不看 pid（容器里 pid 都是 1，判不出是不是同一个进程）；旧格式
// 标记（只有 pid、没有 instance）同样按「异实例」走 TTL。
func isMarkerResidue(m *updateMarker, now time.Time) bool {
	if m == nil {
		return true
	}
	if m.Instance != "" && m.Instance == updateInstanceID() {
		return true
	}
	started, err := time.Parse(time.RFC3339, m.StartedAt)
	if err != nil {
		return true // 时间戳损坏按残留处理，保证标记总能自愈
	}
	return now.Sub(started) > updateMarkerTTL
}

// updateInProgress 报告本进程是否有自更新在途（stage 处于过渡态）；在途时返回
// 状态快照。备份/恢复的准入闸（enterMaintenance）据此拒绝。
func updateInProgress() (UpdateState, bool) {
	updateMu.Lock()
	defer updateMu.Unlock()
	switch updateState.Stage {
	case UpdateIdle, UpdateDone, UpdateError:
		return updateState, false
	}
	return updateState, true
}

// SetUpdateStageForTest 设置更新阶段并返回还原函数：仅供 service / api 两层的单测
// 驱动「更新在途」这一进程内状态（备份/恢复 ↔ 自更新互斥与 409 映射的用例）。
func SetUpdateStageForTest(st UpdateState) (restore func()) {
	updateMu.Lock()
	old := updateState
	updateState = st
	updateMu.Unlock()
	return func() {
		updateMu.Lock()
		updateState = old
		updateMu.Unlock()
	}
}

// otherInstanceUpdating 读 KV 标记：另一实例在途（未过期、非本实例）时返回冲突
// 错误（既是 ErrUpdateInProgress 也是 ErrBackupBusy，处理器映射 409）。本实例的
// 残迹、已过期、时间戳损坏都不拦；读失败也不拦——KV 只是跨实例的第二道保险，
// 读不到时由进程内的 stage 与互斥位把守，不让数据层抖动卡死备份恢复。
func otherInstanceUpdating(ctx context.Context) error {
	marker, err := readUpdateMarker(ctx)
	if err != nil || marker == nil {
		return nil
	}
	if isMarkerResidue(marker, time.Now()) {
		return nil
	}
	return &maintenanceBusyError{fmt.Sprintf(
		"另一实例（%s）自 %s 起在更新中，期间不能执行恢复：恢复会重写共享库，对方重启后新版本会对着半恢复的库跑启动期 DDL。该实例若已异常退出，标记将在 %v 后过期自愈",
		marker.Instance, marker.StartedAt, updateMarkerTTL)}
}

// TaskBusyInfo 是触发更新时的任务占位快照：更新会替换二进制并重启进程，在队与
// 运行中的侦察任务会被中断。数字来自既有 repo 统计（taskRepo.StatusCounts 全局
// 口径）；数据层不可用时 Known=false，只提示不阻断。
type TaskBusyInfo struct {
	Queued  int  `json:"queued"`
	Running int  `json:"running"`
	Known   bool `json:"known"`
}

// taskBusySnapshot 取全局任务占用计数（pending=在队，running=运行中）。
func taskBusySnapshot(ctx context.Context) TaskBusyInfo {
	r := repo.Default()
	if r == nil || r.Pool() == nil {
		return TaskBusyInfo{}
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	counts, err := r.Tasks().StatusCounts(cctx, "")
	if err != nil {
		log.Printf("[self-update] 任务占用统计失败（忽略，不阻断触发）: %v", err)
		return TaskBusyInfo{}
	}
	return TaskBusyInfo{
		Queued:  counts[string(models.TaskStatusPending)],
		Running: counts[string(models.TaskStatusRunning)],
		Known:   true,
	}
}

// Hint 生成响应里的中文提示；无任务占用时返回空串（界面做减法，不堆文案）。
func (t TaskBusyInfo) Hint() string {
	if !t.Known || (t.Queued == 0 && t.Running == 0) {
		return ""
	}
	return fmt.Sprintf("当前有 %d 个在队、%d 个运行中任务，更新重启会中断它们", t.Queued, t.Running)
}

// StartSelfUpdate 启动自更新。互斥四步：进程内 CAS 拒绝本进程在途重触发 →
// 抢维护互斥位（有备份/恢复在途则拒绝）→ KV 标记拒绝另一实例在途（残留按
// 过期清理）→ 落新标记后放行。互斥位自放行起由本次更新持有，直到 runSelfUpdate
// 返回（失败路径的 defer）或进程退出（成功路径）。
// 返回值携带任务占用快照，供响应提示（触发不被占用阻断）。
func StartSelfUpdate(targetVersion string) (UpdateState, TaskBusyInfo, error) {
	busy := taskBusySnapshot(context.Background())

	updateMu.Lock()
	if updateState.Stage != UpdateIdle && updateState.Stage != UpdateDone && updateState.Stage != UpdateError {
		st := updateState
		updateMu.Unlock()
		return st, busy, fmt.Errorf("%w（开始于 %s）", ErrUpdateInProgress, st.StartedAt)
	}
	// 维护互斥位（备份/恢复 ↔ 自更新）：在同一个 updateMu 区间里「查 stage →
	// 抢位 → 置 stage」一步完成。enterMaintenance（备份/恢复侧）先在 updateMu 内读
	// stage、再抢位，于是两边必然分出先后：那边看到空闲后抢位，要么抢在这里之前
	//（随后这里抢位失败、直接拒绝），要么这里已经持位（那边抢位失败）。TryLock 不
	// 阻塞，不存在持 updateMu 等位的死锁。抢不到位 = 有备份/恢复在途：不动 stage。
	if !maintenanceMu.TryLock() {
		updateMu.Unlock()
		return UpdateState{Stage: UpdateIdle}, busy, &maintenanceBusyError{
			"更新未启动：已有备份或恢复任务在进行中。自更新会替换二进制并重启进程，打断恢复会留下半恢复的库，请等待其完成后再试",
		}
	}
	// CAS 成功即置位，并记下代数：KV 校验若拒绝触发，只有代数仍匹配时才回滚——
	// 防 KV 读超时（最长 5s）期间另一触发已接管状态位，被本次误滚回。
	updateGen++
	gen := updateGen
	updateState = UpdateState{Stage: UpdateChecking, StartedAt: time.Now().Format("2006-01-02 15:04:05"), TargetVersion: targetVersion}
	updateMu.Unlock()
	rollback := func() {
		updateMu.Lock()
		if updateGen == gen {
			updateState = UpdateState{Stage: UpdateIdle}
		}
		updateMu.Unlock()
		// 互斥位由本次触发持有，本次没启动成更新就得还回去（runSelfUpdate 不会跑）。
		maintenanceMu.Unlock()
	}

	// KV 标记第二道保险：另一实例的在途标记（未过期、非本实例）→ 拒绝；
	// 残留（本实例 / 已过期 / 时间戳损坏）→ 清掉放行。数据层不可用时跳过。
	mctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	marker, merr := readUpdateMarker(mctx)
	if merr != nil {
		log.Printf("[self-update] 读取更新互斥标记失败（继续，仅进程内互斥生效）: %v", merr)
	}
	if marker != nil {
		if isMarkerResidue(marker, time.Now()) {
			log.Printf("[self-update] 清理残留更新标记（instance=%s started_at=%s）", marker.Instance, marker.StartedAt)
			clearUpdateMarker(mctx)
		} else {
			rollback()
			return UpdateState{Stage: UpdateIdle}, busy, fmt.Errorf(
				"%w：另一实例（%s）自 %s 起在更新中；该实例若已异常退出，标记将在 %v 后过期自愈",
				ErrUpdateInProgress, marker.Instance, marker.StartedAt, updateMarkerTTL)
		}
	}
	writeUpdateMarker(mctx, targetVersion)

	// 后台协程走 GoSafe（§6.1）：panic 时先走 runSelfUpdate 的 defer 还互斥位、清
	// 标记，再被 GoSafe 收掉，不再裸写 go func。互斥位随之交接给更新协程。
	GoSafe("self-update", func() { runSelfUpdate(targetVersion) })
	return GetUpdateState(), busy, nil
}

// runSelfUpdate 是更新协程的外壳：定总时限，持有维护互斥位与 KV 标记的整个生命周期；
// 更新本体在 performSelfUpdate。
func runSelfUpdate(targetVersion string) {
	// 45 分钟总上限：出网代理速度 ~15KB/s 时 25MB 资产要跑 28 分钟，
	// 10 分钟的旧上限会在下载中段把整体 ctx 掐死（表现为"两路均失败"）。
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()

	// 维护互斥位由 StartSelfUpdate 交接而来：失败/panic 路径在此归还；成功路径进程
	// 直接退出，无需归还。归还前 stage 已是终态（UpdateError），备份/恢复不会撞上
	// 在途更新。
	defer maintenanceMu.Unlock()

	// 无论成功/失败/panic 都要清掉 KV 互斥标记（os.Exit 路径在下方 AfterFunc 里
	// 单独清——os.Exit 不走 defer）。
	defer clearUpdateMarker(context.Background())

	selfUpdateJob(ctx, targetVersion)
}

// selfUpdateJob 是更新本体（检测 → 下载 → 校验 → 替换 → 延迟退出）。单独成变量供
// 单测替换为阻塞桩：验证互斥位的交接与归还时，外壳 runSelfUpdate 的 defer 原样执行。
var selfUpdateJob = performSelfUpdate

func performSelfUpdate(ctx context.Context, targetVersion string) {

	// 1. 找到目标版本对应平台架构的 tar.gz 资产
	rel, err := fetchLatestRelease(ctx)
	if err != nil {
		setUpdateState(UpdateError, 0, 0, 0, targetVersion, "获取 Release 失败: "+err.Error())
		return
	}
	wantTar := "4zreark_" + strings.TrimPrefix(rel.TagName, "v") + "_linux_" + runtime.GOARCH + ".tar.gz"
	var tarURL string
	var tarSize int64
	var checksumURL string
	for _, a := range rel.Assets {
		if a.Name == wantTar {
			tarURL, tarSize = a.BrowserDownloadURL, a.Size
		}
		if a.Name == "checksums.txt" {
			checksumURL = a.BrowserDownloadURL
		}
	}
	if tarURL == "" {
		setUpdateState(UpdateError, 0, 0, 0, targetVersion, "Release 缺少资产 "+wantTar)
		return
	}

	// 2. 下载（字节级进度）
	exe, err := os.Executable()
	if err != nil {
		setUpdateState(UpdateError, 0, 0, 0, targetVersion, err.Error())
		return
	}
	if real, rerr := filepath.EvalSymlinks(exe); rerr == nil {
		exe = real
	}
	dir := filepath.Dir(exe)
	tmpTar := filepath.Join(dir, ".update.new.tar.gz")

	// 下载双路重试：GitHub 的 release CDN 直连会被间歇性掐断（实测 1KB/s 停滞），
	// 出网代理反而能跑满（15KB/s）。第一路强制直连 + 30 秒无进展看门狗，
	// 第二路走环境代理（ProxyFromEnvironment，服务进程继承 https_proxy）。
	var downloaded int64
	downloadErr := error(nil)
	resumed := false
	for _, mode := range []struct {
		label    string
		useProxy bool
	}{
		{"环境代理", true},
		{"直连", false},
		{"环境代理", true},
	} {
		var wasResumed bool
		downloadErr = downloadReleaseAsset(ctx, tarURL, tmpTar, mode.useProxy, &downloaded, tarSize, targetVersion, &wasResumed)
		resumed = resumed || wasResumed
		if downloadErr == nil {
			break
		}
		log.Printf("[self-update] %s下载失败（已取 %d 字节）: %v，切换下一路", mode.label, downloaded, downloadErr)
		setUpdateState(UpdateDownloading, float64(downloaded)/float64(tarSize)*100, downloaded, tarSize, targetVersion, "")
	}
	if downloadErr != nil {
		setUpdateState(UpdateError, 0, 0, 0, targetVersion, "两路下载均失败（直连+环境代理）: "+downloadErr.Error())
		return
	}

	// 3. sha256 校验（对照 checksums.txt）——校验是安全底线，拉不到校验文件视为失败
	setUpdateState(UpdateVerifying, 100, downloaded, tarSize, targetVersion, "")
	resp2, err := ghGet(ctx, checksumURL, 3)
	if err != nil {
		_ = os.Remove(tmpTar)
		setUpdateState(UpdateError, 0, 0, 0, targetVersion, "拉取 checksums.txt 失败: "+err.Error())
		return
	}
	sumsBytes, err := io.ReadAll(io.LimitReader(resp2.Body, 1<<20))
	resp2.Body.Close()
	if err != nil {
		_ = os.Remove(tmpTar)
		setUpdateState(UpdateError, 0, 0, 0, targetVersion, err.Error())
		return
	}
	want := findChecksum(string(sumsBytes), wantTar)
	if want == "" {
		_ = os.Remove(tmpTar)
		setUpdateState(UpdateError, 0, 0, 0, targetVersion, "checksums.txt 中没有 "+wantTar)
		return
	}
	got, herr := fileSHA256(tmpTar)
	if herr != nil || got != want {
		_ = os.Remove(tmpTar)
		setUpdateState(UpdateError, 0, 0, 0, targetVersion, "校验失败: want="+shortHash(want)+" got="+shortHash(got))
		return
	}

	// 4. 解出 server 二进制
	setUpdateState(UpdateReplacing, 100, downloaded, tarSize, targetVersion, "")
	newBin, err := extractServerBinary(tmpTar, dir)
	if err != nil {
		_ = os.Remove(tmpTar)
		setUpdateState(UpdateError, 0, 0, 0, targetVersion, err.Error())
		return
	}
	_ = os.Remove(tmpTar)

	// 5. 备份旧版 → 原子替换 → 延迟退出（supervise 拉起新版本）
	backup := exe + ".bak"
	_ = os.Remove(backup)
	if err := os.Rename(exe, backup); err != nil {
		setUpdateState(UpdateError, 0, 0, 0, targetVersion, "备份旧版失败: "+err.Error())
		return
	}
	if err := os.Rename(newBin, exe); err != nil {
		_ = os.Rename(backup, exe) // 回滚
		setUpdateState(UpdateError, 0, 0, 0, targetVersion, "替换失败: "+err.Error())
		return
	}
	_ = os.Chmod(exe, 0o755)
	setUpdateState(UpdateRestarting, 100, downloaded, tarSize, targetVersion, "")
	log.Printf("[self-update] 已替换为新版本 %s，2 秒后退出重启", rel.TagName)
	time.AfterFunc(2*time.Second, func() {
		clearUpdateMarker(context.Background()) // 先清标记再退出，避免残留到新进程
		os.Exit(0)                              // supervise 循环自动拉起新二进制
	})
}

func fetchText(ctx context.Context, url string) (string, error) {
	client := updateHTTPClient(30 * time.Second)
	resp, err := client.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func findChecksum(sums, filename string) string {
	for _, line := range strings.Split(sums, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.HasSuffix(fields[1], filename) {
			return fields[0]
		}
	}
	return ""
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func shortHash(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// downloadReleaseAsset 单路下载（带 30 秒无进展看门狗 + 断点续传），写 dest 并实时回报进度。
// resumed=true 表示从 dest 已有字节处续传（Range 请求）。
func downloadReleaseAsset(ctx context.Context, url, dest string, useEnvProxy bool, downloaded *int64, total int64, targetVersion string, resumed *bool) error {
	transport := &http.Transport{Proxy: nil}
	if useEnvProxy {
		transport = &http.Transport{Proxy: http.ProxyFromEnvironment}
	}
	client := &http.Client{Timeout: 60 * time.Minute, Transport: transport}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	// 断点续传：目标文件已有部分字节则从断点继续（Range 不支持时服务端返回 200 全量，同样兼容）
	if fi, serr := os.Stat(dest); serr == nil && fi.Size() > 0 && fi.Size() < total {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", fi.Size()))
		*downloaded = fi.Size()
		*resumed = true
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// 服务端不支持 Range（200 全量）：回退重写
	if *resumed && resp.StatusCode == http.StatusOK {
		*resumed = false
		*downloaded = 0
	}
	if resp.StatusCode != http.StatusPartialContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if total <= 0 && resp.ContentLength > 0 {
		total = resp.ContentLength
	}
	flag := os.O_WRONLY
	if *resumed {
		flag |= os.O_APPEND
	} else {
		flag |= os.O_TRUNC
	}
	f, err := os.OpenFile(dest, flag, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()

	var lastProgress time.Time = time.Now()
	lastProgressBytes := int64(0)
	buf := make([]byte, 64<<10)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			*downloaded += int64(n)
			lastProgress = time.Now()
			if _, werr := f.Write(buf[:n]); werr != nil {
				return werr
			}
			if total > 0 {
				setUpdateState(UpdateDownloading, float64(*downloaded)/float64(total)*100, *downloaded, total, targetVersion, "")
			}
		}
		if rerr != nil {
			if strings.Contains(rerr.Error(), "EOF") {
				// 流"正常"结束也必须核对字节数：被掐断的连接同样以 EOF 收尾，
				// 短包不解压直接判失败（否则截断包会在解压阶段才暴露）
				if total > 0 && *downloaded < total {
					return fmt.Errorf("下载不完整 %d/%d 字节，连接被中途掐断", *downloaded, total)
				}
				return nil
			}
			return rerr
		}
		// 看门狗（速度感知）：完全停滞 30 秒，或 30 秒内进展不足 64KB（<2KB/s，
		// 实测直连 GitHub CDN 会被压到这个量级），放弃本路换下一路
		if time.Since(lastProgress) > 30*time.Second {
			return fmt.Errorf("30 秒完全无进展，疑似连接被掐断")
		}
		if time.Since(lastProgress) > 30*time.Second {
			if *downloaded == lastProgressBytes {
				return fmt.Errorf("30 秒完全无进展，疑似连接被掐断")
			}
			if *downloaded-lastProgressBytes < 64<<10 {
				return fmt.Errorf("下载速度过低（30 秒 <64KB），切换线路")
			}
			lastProgressBytes = *downloaded
			lastProgress = time.Now()
		}
	}
}

// extractServerBinary 从 tar.gz 里解出 server 二进制到 dir/.update.new。
func extractServerBinary(tarPath, dir string) (string, error) {
	f, err := os.Open(tarPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", fmt.Errorf("解压失败: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	out := filepath.Join(dir, ".update.new")
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
		if filepath.Base(hdr.Name) != "server" || hdr.Typeflag != tar.TypeReg {
			continue
		}
		outF, err := os.OpenFile(out, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
		if err != nil {
			return "", err
		}
		if _, err := io.Copy(outF, tr); err != nil {
			outF.Close()
			return "", err
		}
		outF.Close()
		return out, nil
	}
	return "", fmt.Errorf("压缩包里没有 server 二进制")
}

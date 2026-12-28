package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/backup"
)

// BackupService 备份/恢复的 Web 编排层。
//
// 分工（对应 cmd/backup 的 CLI 包装）：internal/backup 是唯一核心实现（pg_dump/
// pg_restore shell out、归档打包与校验、manifest 读写），cmd/backup 与本服务都只
// 做编排接线，不复制逻辑。本服务在核心之上补齐 HTTP 侧关注点：
//   - 目录约定：备份目录与 CLI 的默认值一致（工作目录下 backups/，ZRE_BACKUP_DIR
//     覆盖），保证 API 建的备份 CLI 的 list 也能看到、反之亦然；
//   - 并发互斥：备份、恢复与自更新共用一把维护互斥位（maintenanceMu，TryLock），
//     恢复进行中拒绝并发触发，备份/恢复进行中拒绝触发自更新；
//   - 大小守卫：上传（multipart 总量上限）与下载（响应体上限）各设一道闸。

const (
	// BackupDirEnv 允许部署侧把备份目录挪到可写卷（容器里工作目录可能只读）。
	BackupDirEnv = "ZRE_BACKUP_DIR"
	// BackupNameRe 是备份名的合法形态：字母数字开头，含点/横线/下划线，防路径穿越。
	BackupNameRe = `^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$`
)

var (
	// BackupMaxUploadBytes 是上传恢复的 multipart 总量上限（4 GiB）。
	// 超限直接拒收，避免把整库回灌流量当成正常上传慢慢吞。var 便于测试收紧。
	BackupMaxUploadBytes int64 = 4 << 30
	// BackupMaxDownloadBytes 是下载响应体上限（8 GiB）：.zrebackup 正常在
	// 百 MB 量级，超过该阈值视为目录里混入了异常大文件，拒绝流式回传。
	BackupMaxDownloadBytes int64 = 8 << 30
)

// ErrBackupBusy 表示已有备份/恢复任务在执行（TryLock 未抢到锁）。处理器映射为
// HTTP 409（取舍理由与 ErrUpdateInProgress 相同：并发状态冲突，不是业务失败）。
var ErrBackupBusy = errors.New("已有备份或恢复任务在进行中，请稍后重试")

// maintenanceMu 是平台级维护动作（备份、恢复、自更新）的进程内互斥位。
//
// 自更新会替换二进制并 os.Exit(0)：恢复进行中被它打断，pg_restore 半途而废留下
// 半恢复的库；备份进行中被它打断，归档是直写最终路径（writeArchiveFile），会留下
// 截断的 .zrebackup。所以三类动作互斥——备份/恢复之间由它串行，自更新自
// StartSelfUpdate 放行起全程持有，直到 runSelfUpdate 返回或进程退出。进程级而非
// 实例级：处理器各自 NewBackupService()，守的却是同一个进程的同一份二进制与库。
// 跨进程实例靠 system.updating KV 标记（system_update.go），本位只管进程内。
var maintenanceMu sync.Mutex

// maintenanceBusyError 表示维护互斥位被「另一类」维护动作占着（更新在途挡住
// 备份/恢复，或备份/恢复在途挡住更新）。同一份错误既是 ErrUpdateInProgress 也是
// ErrBackupBusy：备份处理器（isBusyErr）与更新处理器（ErrUpdateInProgress → 409）
// 既有的 409 映射直接生效，消息则按实际占用方书写。
type maintenanceBusyError struct{ msg string }

func (e *maintenanceBusyError) Error() string { return e.msg }
func (e *maintenanceBusyError) Is(target error) bool {
	return target == ErrUpdateInProgress || target == ErrBackupBusy
}

// enterMaintenance 是备份/恢复的准入闸，三道检查全部立即返回、不排队：
//  1. 本进程有自更新在途 → 拒绝（更新会替换二进制并重启进程）；
//  2. （仅恢复）KV 标记显示另一实例在途 → 拒绝（恢复会重写共享库，见
//     otherInstanceUpdating）；
//  3. 维护互斥位被另一备份/恢复占着 → 拒绝。
//
// 第 1 道在 updateMu 内读 stage：StartSelfUpdate 在同一个 updateMu 区间里完成
// 「查 stage → 抢互斥位 → 置 stage」，所以这里看到空闲后去抢位，要么抢在更新之前
// （更新随后抢位失败），要么更新已经持位（这里抢位失败），不存在两边都放行。
// 返回的 release 由调用方 defer；冲突语义先于配置/路径校验。
func enterMaintenance(ctx context.Context, op string, crossInstance bool) (release func(), err error) {
	if st, busy := updateInProgress(); busy {
		return nil, &maintenanceBusyError{fmt.Sprintf(
			"平台更新已在进行中（开始于 %s），期间不能执行%s：更新会替换二进制并重启进程，打断%s会留下不完整的结果，请等待更新完成后再试",
			st.StartedAt, op, op)}
	}
	if crossInstance {
		mctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if err := otherInstanceUpdating(mctx); err != nil {
			return nil, err
		}
	}
	if !maintenanceMu.TryLock() {
		return nil, ErrBackupBusy
	}
	return maintenanceMu.Unlock, nil
}

var backupNameRe = regexp.MustCompile(BackupNameRe)

// BackupService 导出给 api 层使用；create/restore 共用进程级维护互斥位（maintenanceMu）。
type BackupService struct {
	// targetFn 是连接目标的取值接缝（默认读 config.Loaded()），单测注入假目标。
	targetFn func() (backup.Target, error)
}

func NewBackupService() *BackupService {
	return &BackupService{targetFn: targetFromLoadedConfig}
}

// LockForTest 占住维护互斥位，仅供 api 层并发冲突（409）单测使用。
func (s *BackupService) LockForTest() { maintenanceMu.Lock() }

// UnlockForTest 释放 LockForTest 占用的互斥位。
func (s *BackupService) UnlockForTest() { maintenanceMu.Unlock() }

// Dir 返回备份目录：ZRE_BACKUP_DIR 优先，默认与 CLI 的 -o backups 相同
// （相对工作目录），CLI 与 API 共看同一份备份库。
func (s *BackupService) Dir() string {
	if p := strings.TrimSpace(os.Getenv(BackupDirEnv)); p != "" {
		return p
	}
	return "backups"
}

// targetFromLoadedConfig 把已加载的全局配置映射为核心库的连接目标（与
// cmd/backup 的 targetFromConfig 同构；密码只进 PGPASSWORD，不进 manifest）。
func targetFromLoadedConfig() (backup.Target, error) {
	cfg := config.Loaded()
	if cfg == nil || cfg.Postgres.DBName == "" {
		return backup.Target{}, errors.New("数据库连接信息缺失（config 未加载或 postgres.dbname 为空）")
	}
	pg := cfg.Postgres
	return backup.Target{
		Host:     pg.Host,
		Port:     pg.Port,
		User:     pg.User,
		Password: pg.Password,
		DBName:   pg.DBName,
		Schema:   pg.Schema,
		SSLMode:  pg.SSLMode,
	}, nil
}

// BackupItem 是 List/上传后的响应行：名字、大小、时间与 manifest 摘要。
// Manifest 解析失败（损坏文件）不吞：Err 带给前端标红，其余行照常展示。
type BackupItem struct {
	Name             string             `json:"name"`
	Size             int64              `json:"size"`
	CreatedAt        string             `json:"created_at,omitempty"`
	Source           *backup.SourceInfo `json:"source,omitempty"`
	PgDumpVersion    string             `json:"pg_dump_version,omitempty"`
	FileCount        int                `json:"file_count,omitempty"`
	RowCounts        map[string]*int64  `json:"row_counts,omitempty"`
	ExcludedTables   []string           `json:"excluded_tables,omitempty"`
	RedactedSettings []string           `json:"redacted_settings,omitempty"`
	Err              string             `json:"err,omitempty"`
}

func itemFromSummary(s backup.BackupSummary) BackupItem {
	item := BackupItem{Name: s.Name, Size: s.Size}
	if s.Err != nil {
		item.Err = s.Err.Error()
		return item
	}
	m := s.Manifest
	item.CreatedAt = m.CreatedAt.Format("2006-01-02 15:04:05")
	item.Source = &m.Source
	item.PgDumpVersion = m.PgDumpVersion
	item.FileCount = len(m.Files)
	item.RowCounts = m.RowCounts
	item.ExcludedTables = m.ExcludedTables
	item.RedactedSettings = m.RedactedSettings
	return item
}

// List 列出备份目录（含大小/时间）。目录不存在返回空清单，不报错。
func (s *BackupService) List() []BackupItem {
	items := backup.List(s.Dir())
	out := make([]BackupItem, 0, len(items))
	for _, it := range items {
		out = append(out, itemFromSummary(it))
	}
	return out
}

// validBackupName 校验备份名并返回带扩展名的安全路径：拒绝目录穿越（..、分隔符、
// 绝对路径）与扩展名注入；返回值一定落在备份目录内。
func (s *BackupService) validBackupPath(name string) (string, error) {
	if !backupNameRe.MatchString(name) || strings.Contains(name, "..") {
		return "", fmt.Errorf("备份名 %q 不合法（仅允许字母数字与 . _ -，且不能以点开头）", name)
	}
	dir := s.Dir()
	p := filepath.Join(dir, name+backup.Ext)
	if abs, err := filepath.Abs(p); err == nil {
		if absDir, derr := filepath.Abs(dir); derr == nil && absDir != abs && !strings.HasPrefix(abs, absDir+string(os.PathSeparator)) {
			return "", fmt.Errorf("备份路径越界: %s", name)
		}
	}
	return p, nil
}

// Create 执行一次全量备份（照 CLI 既有选项：名默认 zre-<时间戳>，noBlobs 对应
// pg_dump --no-blobs 排除大对象）。维护互斥位准入（自更新在途、另一备份/恢复在途
// 均 409）；告警/子进程输出截尾并入错误，便于在 API 响应里直接看到 pg_dump 失败原因。
func (s *BackupService) Create(ctx context.Context, name string, noBlobs bool) (*backup.CreateResult, error) {
	// 冲突语义先于配置校验。备份只在进程内判更新在途：另一实例更新重启不影响
	// 本进程的 pg_dump，不拦（恢复才拦，见 Restore）。
	release, err := enterMaintenance(ctx, "备份", false)
	if err != nil {
		return nil, err
	}
	defer release()
	target, err := s.targetFn()
	if err != nil {
		return nil, err
	}

	var warnBuf strings.Builder
	res, err := backup.Create(ctx, backup.CreateOptions{
		Target:  target,
		OutDir:  s.Dir(),
		Name:    name,
		NoBlobs: noBlobs,
		Timeout: backup.DefaultTimeout,
		Stderr:  &warnBuf,
		Warn:    &warnBuf,
	})
	if err != nil {
		return nil, fmt.Errorf("%v\n%s", err, tailLines(warnBuf.String(), 10))
	}
	log.Printf("[backup] 已创建备份 %s (%d 字节)", res.Path, res.Size)
	return res, nil
}

// tailLines 取文本最后 n 行（错误信息摘要；与 internal/backup 内部实现同语义）。
func tailLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// OpenForDownload 打开待下载的备份文件：校验名字（防穿越）→ 确认存在 →
// 大小上限守卫。调用方拿 *os.File 流式回传（Close 由调用方负责）。
func (s *BackupService) OpenForDownload(name string) (*os.File, int64, error) {
	p, err := s.validBackupPath(name)
	if err != nil {
		return nil, 0, err
	}
	fi, err := os.Stat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, os.ErrNotExist
		}
		return nil, 0, err
	}
	if fi.IsDir() {
		return nil, 0, fmt.Errorf("%s 不是备份文件", name)
	}
	if fi.Size() > BackupMaxDownloadBytes {
		return nil, 0, fmt.Errorf("备份文件 %s 超过下载上限（%d > %d 字节），请改用服务器本地路径获取", name, fi.Size(), BackupMaxDownloadBytes)
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, 0, err
	}
	return f, fi.Size(), nil
}

// SaveUpload 把上传的备份文件落进备份目录并立即校验归档完整性（manifest 存在、
// 成员 sha256 一致——照 internal/backup 既有实现），损坏文件不进备份库。
// 落盘按 maxBytes 截断：超限即失败，不会把整个盘写满。
// 返回落盘后的备份名（供前端接着调 restore）。
func (s *BackupService) SaveUpload(r io.Reader, filename string, maxBytes int64) (string, error) {
	base := filepath.Base(strings.TrimSpace(filename))
	base = strings.TrimSuffix(base, backup.Ext)
	if base == "" || !backupNameRe.MatchString(base) || strings.Contains(base, "..") {
		base = backup.DefaultBackupName(time.Now())
	}
	dir := s.Dir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("创建备份目录失败: %w", err)
	}
	p := filepath.Join(dir, base+backup.Ext)
	if _, err := os.Stat(p); err == nil {
		return "", fmt.Errorf("备份 %s 已存在，请改名后重新上传（不覆盖既有备份）", base)
	}

	// 先写临时文件再校验、再改名：损坏或超限的上传不会以最终名留在备份目录。
	// 临时名由 os.CreateTemp 生成（<名>.<随机>.uploading）：同名并发上传各写各的
	// 临时文件，不会互相截断——固定名下两个请求写同一个文件，一方的字节可能借
	// 另一方校验通过后以最终名入库。
	tmp, err := os.CreateTemp(dir, base+".*.uploading")
	if err != nil {
		return "", fmt.Errorf("创建临时文件失败: %w", err)
	}
	tmpName := tmp.Name()
	tmp.Close()
	defer os.Remove(tmpName)
	if err := copyLimited(r, tmpName, maxBytes); err != nil {
		return "", err
	}
	if _, err := backup.ValidateArchive(tmpName); err != nil {
		return "", fmt.Errorf("上传的备份校验失败（归档不完整或被篡改）: %w", err)
	}
	if err := os.Rename(tmpName, p); err != nil {
		return "", err
	}
	return base, nil
}

// copyLimited 把 r 写入 dest，超过 maxBytes 立即失败（上传大小上限的执行点）。
func copyLimited(r io.Reader, dest string, maxBytes int64) error {
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	n, err := io.Copy(f, io.LimitReader(r, maxBytes+1))
	if err != nil {
		return err
	}
	if n > maxBytes {
		return fmt.Errorf("上传超过大小上限（上限 %d 字节）", maxBytes)
	}
	return nil
}

// RestoreOptions 是 API 侧恢复参数：备份名（库内已存在）或已落盘的路径（上传即恢复）。
type RestoreOptions struct {
	Path string // 优先；为空时按 Name 解析
	Name string
	Drop bool // true = 先 DROP SCHEMA CASCADE 全量重建；false = --clean 逐对象替换
}

// Restore 执行恢复（破坏性操作，handler 层已做 confirm 门；这里做互斥与接线）。
//
// 与 CLI 的差异：Force 恒为 true——活跃连接阈值检查对本 API 无意义：Web 进程自己
// 就持有连接池（pgxpool MinConns 起步就有若干连接），检查永远会拒。要彻底重建
// （先停平台）请走 CLI；API 恢复定位是「平台在线时的同版本数据回灌」。
func (s *BackupService) Restore(ctx context.Context, opts RestoreOptions) (*backup.RestoreResult, error) {
	// 冲突语义先于配置/路径校验，全部立即拒绝（409）、不排队：自更新在途（进程内
	// stage）、另一实例在途（KV 标记）、另一备份/恢复在途（维护互斥位）。恢复会
	// 重写共享库，所以连另一实例的更新也拦：对方重启后新版本会对着半恢复的库跑
	// 启动期 DDL。
	release, err := enterMaintenance(ctx, "恢复", true)
	if err != nil {
		return nil, err
	}
	defer release()

	target, err := s.targetFn()
	if err != nil {
		return nil, err
	}
	path := opts.Path
	if path == "" {
		path, err = s.validBackupPath(opts.Name)
		if err != nil {
			return nil, err
		}
		if _, serr := os.Stat(path); serr != nil {
			if os.IsNotExist(serr) {
				return nil, fmt.Errorf("备份 %s 不存在", opts.Name)
			}
			return nil, serr
		}
	}

	var warnBuf strings.Builder
	res, err := backup.Restore(ctx, backup.RestoreOptions{
		File:    path,
		Target:  target,
		Drop:    opts.Drop,
		Force:   true, // 见函数注释：Web 进程自身连接池必然计入活跃连接
		Root:    ".",  // 文件卷落地根 = 工作目录，与 CLI 相同
		Timeout: backup.DefaultTimeout,
		Stderr:  &warnBuf,
		Warn:    &warnBuf,
	})
	if err != nil {
		return nil, fmt.Errorf("%v\n%s", err, tailLines(warnBuf.String(), 10))
	}
	log.Printf("[backup] 恢复完成 file=%s files=%d busy_conns=%d", path, len(res.FilesRestored), res.BusyConns)
	return res, nil
}

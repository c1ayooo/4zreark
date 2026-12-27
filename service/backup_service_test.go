package service

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/internal/backup"
)

// BackupService 的 HTTP 侧守卫单测（不触库）：名字校验、上传校验与上限、
// 下载上限、互斥锁。Create/Restore 需要 pg_dump/pg_restore 与数据库配置，
// 只测配置缺失的明确报错分支。

func testBackupService(t *testing.T) *BackupService {
	t.Helper()
	t.Setenv(BackupDirEnv, t.TempDir())
	return NewBackupService()
}

// writeZreBackup 用导出 API 手工拼一个最小合法 .zrebackup
// （manifest.json + db.dump + files.tar.gz，成员 sha256 与 manifest 一致），
// 模拟 internal/backup.Create 的产物（单测环境没有 pg_dump）。
func writeZreBackup(t *testing.T, dir, name string, corrupt bool) string {
	t.Helper()
	dbContent := []byte("fake-custom-format-dump")
	filesContent := []byte("fake-files-volume")
	// v2 起归档带 settings.sql（app_settings 回填脚本），Create 的产物恒有四个成员。
	settingsContent := []byte("begin;\ncommit;\n")
	if corrupt {
		// 归档里放被篡改的字节，manifest 仍登记原始内容——模拟「打包后被改动」，
		// ValidateArchive 必须凭 sha256 拦下（internal/backup 单测同款手法）。
		dbContent = []byte("tampered-after-hash-recorded")
	}
	m := backup.Manifest{
		Version:   backup.FormatVersion,
		CreatedAt: time.Now(),
		Tool:      "4zreark-backup",
		Source:    backup.SourceInfo{Host: "127.0.0.1", Port: 25433, User: "zre", DBName: "zreark", Schema: "zre"},
	}
	// manifest 的 entries 登记原始内容的哈希与大小。
	for _, e := range []struct {
		name string
		data []byte
	}{{"db.dump", []byte("fake-custom-format-dump")}, {"files.tar.gz", filesContent}, {"settings.sql", settingsContent}} {
		sum := sha256.Sum256(e.data)
		m.Entries = append(m.Entries, backup.EntryInfo{
			Name: e.name, Size: int64(len(e.data)), SHA256: hex.EncodeToString(sum[:]),
		})
	}
	entries := []struct {
		name string
		data []byte
	}{
		{"db.dump", dbContent},
		{"files.tar.gz", filesContent},
		{"settings.sql", settingsContent},
	}

	// manifest 先序列化成字节，再作为 tar 成员写入（tar 成员必须先给 Size 头，
	// 不能把 Writer 直接当 manifest 输出）。
	var mfBuf bytes.Buffer
	if err := backup.WriteManifest(&mfBuf, &m); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	// 成员顺序照 Create 的约定：manifest 最先（list 只读头部）。
	for _, e := range append([]struct {
		name string
		data []byte
	}{{"manifest.json", mfBuf.Bytes()}}, entries...) {
		hdr := &tar.Header{Name: e.name, Typeflag: tar.TypeReg, Size: int64(len(e.data)), ModTime: time.Now()}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}

	p := filepath.Join(dir, name+backup.Ext)
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestBackupServiceValidPath 备份名防路径穿越：穿越/分隔符/隐藏名一律拒绝，
// 合法名解析结果必须落在备份目录内。
func TestBackupServiceValidPath(t *testing.T) {
	s := testBackupService(t)
	for _, name := range []string{"../etc/passwd", "a/b", ".hidden", "zre..x", "", "空 格"} {
		if _, err := s.validBackupPath(name); err == nil {
			t.Errorf("非法名 %q 应被拒绝", name)
		}
	}
	p, err := s.validBackupPath("zre-20261227-153000")
	if err != nil {
		t.Fatalf("合法名被误拒: %v", err)
	}
	if !strings.HasPrefix(p, s.Dir()+string(os.PathSeparator)) {
		t.Errorf("解析路径应落在备份目录内: %s", p)
	}
	if !strings.HasSuffix(p, backup.Ext) {
		t.Errorf("解析路径应带 %s 后缀: %s", backup.Ext, p)
	}
}

// TestBackupServiceSaveUpload 上传链路：合法归档入库可列出（含大小/时间）；
// 损坏归档被 ValidateArchive 拦下且不留最终文件；同名不覆盖。
func TestBackupServiceSaveUpload(t *testing.T) {
	s := testBackupService(t)

	valid := writeZreBackup(t, t.TempDir(), "zre-good", false)
	raw, err := os.ReadFile(valid)
	if err != nil {
		t.Fatal(err)
	}
	name, err := s.SaveUpload(bytes.NewReader(raw), "zre-good"+backup.Ext, BackupMaxUploadBytes)
	if err != nil {
		t.Fatalf("合法归档上传失败: %v", err)
	}
	if name != "zre-good" {
		t.Errorf("入库名 = %q, want zre-good", name)
	}
	items := s.List()
	if len(items) != 1 || items[0].Name != "zre-good" || items[0].Size <= 0 || items[0].CreatedAt == "" {
		t.Fatalf("List 应返回带大小/时间的单条目: %+v", items)
	}
	if items[0].Source == nil || items[0].Source.DBName != "zreark" {
		t.Errorf("manifest 摘要应带源库信息: %+v", items[0])
	}

	// 同名再传：不覆盖既有备份
	if _, err := s.SaveUpload(bytes.NewReader(raw), "zre-good"+backup.Ext, BackupMaxUploadBytes); err == nil {
		t.Fatal("同名上传应被拒绝（不覆盖既有备份）")
	}

	// 损坏归档：ValidateArchive 拒收，目录里不留最终文件
	bad := writeZreBackup(t, t.TempDir(), "zre-bad", true)
	rawBad, _ := os.ReadFile(bad)
	if _, err := s.SaveUpload(bytes.NewReader(rawBad), "zre-bad"+backup.Ext, BackupMaxUploadBytes); err == nil {
		t.Fatal("损坏归档应被拒收")
	}
	if _, err := os.Stat(filepath.Join(s.Dir(), "zre-bad"+backup.Ext)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("被拒收的归档不应以最终名落盘: %v", err)
	}
}

// firstReadReader 在第一次 Read 之前回调一次（此时 SaveUpload 已建好临时文件、
// 正要开始写入），用于把一个上传精确停在「临时文件已建、内容未写」的在途点。
type firstReadReader struct {
	io.Reader
	once sync.Once
	on   func()
}

func (r *firstReadReader) Read(p []byte) (int, error) {
	r.once.Do(r.on)
	return r.Reader.Read(p)
}

// TestBackupServiceSaveUploadTempNamesUnique 同名并发上传各写各的临时文件：
// 两个上传同时在途时目录里恰有两个 <名>.<随机>.uploading；收尾后不留临时文件，
// 最终名落盘的是一份完整归档。旧实现固定写 <名>.zrebackup.uploading，同名并发
// 互相截断——这里在途计数只会读到 1。
func TestBackupServiceSaveUploadTempNamesUnique(t *testing.T) {
	s := testBackupService(t)
	raw, err := os.ReadFile(writeZreBackup(t, t.TempDir(), "zre-same", false))
	if err != nil {
		t.Fatal(err)
	}

	aStarted := make(chan struct{})
	bStarted := make(chan struct{})
	releaseA := make(chan struct{})
	releaseB := make(chan struct{})
	done := make(chan error, 2)
	go func() {
		_, err := s.SaveUpload(&firstReadReader{Reader: bytes.NewReader(raw), on: func() {
			close(aStarted)
			<-releaseA // 两个上传都停在写入前，保证清点临时文件时双方都在途
		}}, "zre-same"+backup.Ext, BackupMaxUploadBytes)
		done <- err
	}()
	<-aStarted
	go func() {
		_, err := s.SaveUpload(&firstReadReader{Reader: bytes.NewReader(raw), on: func() {
			close(bStarted)
			<-releaseB
		}}, "zre-same"+backup.Ext, BackupMaxUploadBytes)
		done <- err
	}()
	<-bStarted

	if temps, _ := filepath.Glob(filepath.Join(s.Dir(), "*.uploading")); len(temps) != 2 {
		t.Errorf("两个上传同时在途应有 2 个临时文件，得到 %d: %v", len(temps), temps)
	}
	close(releaseA)
	close(releaseB)

	// 两个上传都通过校验、先后 Rename 到同一最终名（后者覆盖前者，两份都是完整
	// 归档）：最终名必须可完整校验，临时文件全部清掉。
	for i := 0; i < 2; i++ {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("并发同名上传不应失败: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("上传未在时限内返回")
		}
	}
	if _, verr := backup.ValidateArchive(filepath.Join(s.Dir(), "zre-same"+backup.Ext)); verr != nil {
		t.Fatalf("最终名落盘的应是完整归档: %v", verr)
	}
	if left, _ := filepath.Glob(filepath.Join(s.Dir(), "*.uploading")); len(left) != 0 {
		t.Fatalf("收尾后不应留临时文件: %v", left)
	}
}

// TestBackupServiceUploadLimit 上传大小上限：超限立即失败，不写满磁盘。
func TestBackupServiceUploadLimit(t *testing.T) {
	s := testBackupService(t)
	old := BackupMaxUploadBytes
	BackupMaxUploadBytes = 64
	t.Cleanup(func() { BackupMaxUploadBytes = old })

	_, err := s.SaveUpload(strings.NewReader(strings.Repeat("x", 65)), "zre-big"+backup.Ext, BackupMaxUploadBytes)
	if err == nil {
		t.Fatal("超限上传应失败")
	}
	if _, serr := os.Stat(filepath.Join(s.Dir(), "zre-big"+backup.Ext)); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("超限上传不应落盘: %v", serr)
	}
}

// TestBackupServiceDownloadGuard 下载守卫：缺失 404（os.ErrNotExist）、
// 正常文件返回大小、超上限拒绝。
func TestBackupServiceDownloadGuard(t *testing.T) {
	s := testBackupService(t)
	if _, _, err := s.OpenForDownload("zre-missing"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("缺失备份应返回 os.ErrNotExist，得到 %v", err)
	}
	if _, _, err := s.OpenForDownload("../../etc/passwd"); err == nil {
		t.Fatal("穿越名应被拒绝")
	}
	p := writeZreBackup(t, s.Dir(), "zre-ok", false)
	f, size, err := s.OpenForDownload("zre-ok")
	if err != nil {
		t.Fatalf("正常下载打开失败: %v", err)
	}
	defer f.Close()
	fi, _ := os.Stat(p)
	if size != fi.Size() {
		t.Errorf("返回大小 %d, want %d", size, fi.Size())
	}

	old := BackupMaxDownloadBytes
	BackupMaxDownloadBytes = 8
	t.Cleanup(func() { BackupMaxDownloadBytes = old })
	if _, _, err := s.OpenForDownload("zre-ok"); err == nil {
		t.Fatal("超过下载上限应拒绝")
	}
}

// TestBackupServiceBusy 维护互斥位：另一操作占住位时 Create/Restore 立即返回
// ErrBackupBusy（处理器映射 409），不排队等待。sync.Mutex 不可重入，必须从
// 并行 goroutine 调用（超时兜底防真死锁挂住测试进程）。
func TestBackupServiceBusy(t *testing.T) {
	s := testBackupService(t)
	s.LockForTest()
	t.Cleanup(func() { s.UnlockForTest() })

	expectBusy := func(name string, fn func() error) {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- fn() }()
		select {
		case err := <-done:
			if !errors.Is(err, ErrBackupBusy) {
				t.Errorf("%s 应返回 ErrBackupBusy，得到 %v", name, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s 未立即返回（互斥应立即拒绝而不是排队）", name)
		}
	}
	expectBusy("Create", func() error { _, err := s.Create(t.Context(), "", false); return err })
	expectBusy("Restore", func() error { _, err := s.Restore(t.Context(), RestoreOptions{Name: "zre-x"}); return err })
}

// TestBackupServiceConfigMissing 配置缺失时给出明确中文错误（不打库、不起 pg 工具）。
func TestBackupServiceConfigMissing(t *testing.T) {
	s := testBackupService(t)
	if _, err := s.Create(t.Context(), "", false); err == nil || !strings.Contains(err.Error(), "数据库连接信息缺失") {
		t.Errorf("Create 应报数据库连接信息缺失，得到 %v", err)
	}
	if _, err := s.Restore(t.Context(), RestoreOptions{Name: "zre-x"}); err == nil || !strings.Contains(err.Error(), "数据库连接信息缺失") {
		t.Errorf("Restore 应报数据库连接信息缺失，得到 %v", err)
	}
}

// TestBackupServiceRestoreNotFound 注入假目标后，不存在的备份名给出明确中文错误，
// 且路径解析不会越过备份目录。
func TestBackupServiceRestoreNotFound(t *testing.T) {
	s := testBackupService(t)
	s.targetFn = func() (backup.Target, error) { return backup.Target{DBName: "zreark", Schema: "zre"}, nil }
	_, err := s.Restore(t.Context(), RestoreOptions{Name: "zre-missing"})
	if err == nil || !strings.Contains(err.Error(), "不存在") {
		t.Errorf("缺失备份应报「不存在」，得到 %v", err)
	}
	_, err = s.Restore(t.Context(), RestoreOptions{Name: "../escape"})
	if err == nil || strings.Contains(err.Error(), "不存在") {
		t.Errorf("穿越名应在名字校验被拒，得到 %v", err)
	}
}

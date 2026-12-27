package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/internal/backup"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// 备份处理器的守卫单测：confirm 门、404/穿越、409 并发冲突、下载流式响应、
// 上传入库。恢复链路止步于 service 层的前置条件报错（不触库、不装 pg_dump / pg_restore 也能跑）。

func setupBackupRouter(t *testing.T) (*gin.Engine, *service.BackupService) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	t.Setenv(service.BackupDirEnv, t.TempDir())
	h := NewSystemBackupHandler()
	r := gin.New()
	r.GET("/api/system/backups", h.List)
	r.POST("/api/system/backups", h.Create)
	r.GET("/api/system/backups/:name/download", h.Download)
	r.POST("/api/system/backups/restore", h.Restore)
	r.POST("/api/system/backups/upload", h.Upload)
	return r, h.backup
}

func doJSON(r *gin.Engine, method, path string, body any) *httptest.ResponseRecorder {
	var reader *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		reader = bytes.NewReader(b)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// buildZreArchiveBytes 拼一个最小合法 .zrebackup（四成员 + 一致 sha256：v2 起含
// app_settings 回填脚本 settings.sql），供上传链路使用；完整校验语义由
// internal/backup 单测保证。
func buildZreArchiveBytes(t *testing.T) []byte {
	t.Helper()
	dbContent := []byte("fake-custom-format-dump")
	filesContent := []byte("fake-files-volume")
	settingsContent := []byte("begin;\ncommit;\n")
	m := backup.Manifest{
		Version:   backup.FormatVersion,
		CreatedAt: time.Now(),
		Tool:      "4zreark-backup",
		Source:    backup.SourceInfo{Host: "127.0.0.1", Port: 25433, User: "zre", DBName: "zreark", Schema: "zre"},
	}
	for _, e := range []struct {
		name string
		data []byte
	}{{"db.dump", dbContent}, {"files.tar.gz", filesContent}, {"settings.sql", settingsContent}} {
		sum := sha256.Sum256(e.data)
		m.Entries = append(m.Entries, backup.EntryInfo{
			Name: e.name, Size: int64(len(e.data)), SHA256: hex.EncodeToString(sum[:]),
		})
	}
	// manifest 先序列化成字节，再作为 tar 成员写入（tar 成员必须先给 Size 头）。
	var mfBuf bytes.Buffer
	if err := backup.WriteManifest(&mfBuf, &m); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range []struct {
		name string
		data []byte
	}{{"manifest.json", mfBuf.Bytes()}, {"db.dump", dbContent}, {"files.tar.gz", filesContent}, {"settings.sql", settingsContent}} {
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Typeflag: tar.TypeReg, Size: int64(len(e.data)), ModTime: time.Now()}); err != nil {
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
	return buf.Bytes()
}

// TestBackupRestoreConfirmGate 恢复是破坏性操作：confirm 不是字面量 "RESTORE"
// 时拒绝执行（400），不会进 service 层。
func TestBackupRestoreConfirmGate(t *testing.T) {
	r, _ := setupBackupRouter(t)
	for _, confirm := range []string{"", "yes", "restore", "RESTORE "} {
		w := doJSON(r, http.MethodPost, "/api/system/backups/restore", map[string]any{
			"name": "zre-x", "confirm": confirm,
		})
		if w.Code != http.StatusBadRequest {
			t.Errorf("confirm=%q 应 400，得到 %d：%s", confirm, w.Code, w.Body.String())
		}
	}
}

// TestBackupOpsRefusedDuringUpdate 自更新在途：创建备份与恢复都回真实 409（更新会
// 替换二进制并重启进程，打断恢复留下半恢复库），文案指明占用方；响应体仍是统一包。
func TestBackupOpsRefusedDuringUpdate(t *testing.T) {
	r, _ := setupBackupRouter(t)
	restore := service.SetUpdateStageForTest(service.UpdateState{
		Stage: service.UpdateDownloading, StartedAt: "2026-01-02 15:04:05", TargetVersion: "v9.9.9",
	})
	t.Cleanup(restore)

	w := doJSON(r, http.MethodPost, "/api/system/backups/restore", map[string]any{
		"name": "zre-x", "confirm": "RESTORE",
	})
	if w.Code != http.StatusConflict {
		t.Fatalf("更新在途时恢复应 409，得到 %d：%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "平台更新已在进行中") || !strings.Contains(w.Body.String(), `"code":409`) {
		t.Errorf("409 响应应指明占用方是更新: %s", w.Body.String())
	}
	if w2 := doJSON(r, http.MethodPost, "/api/system/backups", map[string]any{"name": "zre-y"}); w2.Code != http.StatusConflict {
		t.Errorf("更新在途时创建备份应 409，得到 %d：%s", w2.Code, w2.Body.String())
	}
}

// TestRestoreDoneMessage 恢复完成提示按归档里实际剔除 / 脱敏过的凭据说明重配范围。
func TestRestoreDoneMessage(t *testing.T) {
	cases := []struct {
		name string
		m    backup.Manifest
		want []string
	}{
		{"无脱敏", backup.Manifest{ExcludedTables: []string{"notify_configs"}}, []string{"notify_configs", "需重新配置"}},
		{"脱敏设置", backup.Manifest{RedactedSettings: []string{"network.proxy"}}, []string{"network.proxy", "代理 URL 凭据已在备份时剥离"}},
		{"两者都有", backup.Manifest{ExcludedTables: []string{"notify_configs"}, RedactedSettings: []string{"network.proxy"}}, []string{"notify_configs", "network.proxy"}},
		{"都没有", backup.Manifest{}, []string{"恢复完成"}},
	}
	for _, tc := range cases {
		msg := restoreDoneMessage(tc.m)
		for _, want := range tc.want {
			if !strings.Contains(msg, want) {
				t.Errorf("%s: 提示应含 %q，得到 %q", tc.name, want, msg)
			}
		}
	}
}

// TestBackupRestoreBusy 恢复期间拒绝并发触发：占住 service 互斥锁 → 409，
// 响应体仍是统一 {code,message} 包。
func TestBackupRestoreBusy(t *testing.T) {
	r, svc := setupBackupRouter(t)
	svc.LockForTest()
	t.Cleanup(func() { svc.UnlockForTest() })

	w := doJSON(r, http.MethodPost, "/api/system/backups/restore", map[string]any{
		"name": "zre-x", "confirm": "RESTORE",
	})
	if w.Code != http.StatusConflict {
		t.Fatalf("恢复进行中再次触发应 409，得到 %d：%s", w.Code, w.Body.String())
	}
	var resp utils.Response
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.Code != 409 {
		t.Errorf("409 响应体应是统一 {code,message} 包: %s", w.Body.String())
	}
}

// TestBackupDownload 下载：名字校验拒绝穿越；存在文件流式回传带 disposition；
// 缺失返回 404。
func TestBackupDownload(t *testing.T) {
	r, svc := setupBackupRouter(t)

	for _, name := range []string{"..%2F..%2Fetc%2Fpasswd", "a%2Fb"} {
		req := httptest.NewRequest(http.MethodGet, "/api/system/backups/"+name+"/download", nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest && w.Code != http.StatusNotFound {
			t.Errorf("非法名 %q 应拒绝（400/404），得到 %d", name, w.Code)
		}
	}

	if err := os.WriteFile(filepath.Join(svc.Dir(), "zre-dl"+backup.Ext), []byte("payload-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/system/backups/zre-dl/download", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("下载应 200，得到 %d：%s", w.Code, w.Body.String())
	}
	if w.Body.String() != "payload-bytes" {
		t.Errorf("下载内容不符: %q", w.Body.String())
	}
	if cd := w.Header().Get("Content-Disposition"); !strings.Contains(cd, "zre-dl.zrebackup") {
		t.Errorf("应带 attachment disposition，得到 %q", cd)
	}

	w404 := httptest.NewRecorder()
	r.ServeHTTP(w404, httptest.NewRequest(http.MethodGet, "/api/system/backups/zre-none/download", nil))
	if w404.Code != http.StatusNotFound {
		t.Errorf("缺失备份应 404，得到 %d", w404.Code)
	}
}

// TestBackupUploadNoFile 上传缺 file 字段 → 400。
func TestBackupUploadNoFile(t *testing.T) {
	r, _ := setupBackupRouter(t)
	req := httptest.NewRequest(http.MethodPost, "/api/system/backups/upload", strings.NewReader("not-multipart"))
	req.Header.Set("Content-Type", "multipart/form-data")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("缺 file 字段应 400，得到 %d：%s", w.Code, w.Body.String())
	}
}

// TestBackupUploadStoreThenRestore 上传入库（无 confirm）→ 返回名字不恢复；
// confirm=RESTORE 时门放行进 service（config 缺失 → 明确中文错误，证明已越过门）。
func TestBackupUploadStoreThenRestore(t *testing.T) {
	r, svc := setupBackupRouter(t)
	raw := buildZreArchiveBytes(t)

	upload := func(confirm, filename string) *httptest.ResponseRecorder {
		body := &bytes.Buffer{}
		mw := multipart.NewWriter(body)
		fw, err := mw.CreateFormFile("file", filename)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(raw); err != nil {
			t.Fatal(err)
		}
		if confirm != "" {
			_ = mw.WriteField("confirm", confirm)
		}
		if err := mw.Close(); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/system/backups/upload", body)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	w := upload("", "zre-up"+backup.Ext)
	if w.Code != http.StatusOK {
		t.Fatalf("合法归档上传应 200，得到 %d：%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"restored":false`) {
		t.Errorf("无 confirm 只入库不恢复: %s", w.Body.String())
	}
	items := svc.List()
	if len(items) != 1 || items[0].Name != "zre-up" || items[0].CreatedAt == "" {
		t.Fatalf("上传应入库（含时间）: %+v", items)
	}

	// 同名重复上传被拒（不覆盖既有备份）
	if w2 := upload("", "zre-up"+backup.Ext); w2.Code != http.StatusBadRequest {
		t.Errorf("同名上传应 400，得到 %d：%s", w2.Code, w2.Body.String())
	}

	// 放行到 service 层的证据是「恢复失败:」开头的 400（handler 把 service 的前置条件错误
	// 原样带上）。具体卡在哪一步取决于环境与执行顺序：全局配置没加载时是「数据库连接
	// 信息缺失」，前面别的用例加载过配置（带库门禁会设 ZRE_PG_*）则走到下一步
	//「未找到 pg_restore」。此前写死了前一种，整包跑时必挂、单跑才过。
	w3 := upload("RESTORE", "zre-up2"+backup.Ext)
	if w3.Code != http.StatusBadRequest || !strings.Contains(w3.Body.String(), `"message":"恢复失败: `) {
		t.Errorf("confirm=RESTORE 应放行到 service 层并报前置条件错误，得到 %d：%s", w3.Code, w3.Body.String())
	}
}

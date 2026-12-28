package api

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/c1ayooo/4zreark/internal/backup"
	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"

	"github.com/gin-gonic/gin"
)

// SystemBackupHandler 平台备份/恢复（admin only）：internal/backup 核心 +
// service.BackupService 编排的 REST 面。
//   - 备份 = pg_dump + 文件卷单文件归档（.zrebackup），与 cmd/backup CLI 共用同一
//     核心与目录（CLI 的 list 能看到 API 建的备份，反之亦然）；
//   - 恢复是破坏性操作：必须显式 confirm === "RESTORE"，恢复期间拒绝并发触发（409）；
//   - 明文凭据不进备份（硬规则 6）：notify_configs 的行在 pg_dump 时被剔除；app_settings
//     的行不进转储，导出时剥离代理 URL 内嵌凭据后以 settings.sql 随归档走。两者都记在
//     manifest（excluded_tables / redacted_settings），恢复后对应凭据需重新配置。
//   - 备份/恢复与自更新互斥（service 层维护互斥位）：任一方向冲突都是 409。
type SystemBackupHandler struct {
	backup *service.BackupService
}

func NewSystemBackupHandler() *SystemBackupHandler {
	return &SystemBackupHandler{backup: service.NewBackupService()}
}

// isBusyErr 归一化并发冲突错误：恢复/备份进行中与更新在途共用 409 语义。
func isBusyErr(err error) bool {
	return errors.Is(err, service.ErrBackupBusy) || errors.Is(err, service.ErrUpdateInProgress)
}

// restoreDoneMessage 恢复完成的提示：按归档里实际剔除 / 脱敏过的凭据说明哪些要重配。
func restoreDoneMessage(m backup.Manifest) string {
	switch {
	case len(m.RedactedSettings) > 0 && len(m.ExcludedTables) > 0:
		return fmt.Sprintf("恢复完成；凭据表（%s）与设置 %s 里的代理凭据未随备份恢复，需重新配置",
			strings.Join(m.ExcludedTables, "、"), strings.Join(m.RedactedSettings, "、"))
	case len(m.RedactedSettings) > 0:
		return fmt.Sprintf("恢复完成；设置 %s 里的代理 URL 凭据已在备份时剥离，需重新填写",
			strings.Join(m.RedactedSettings, "、"))
	case len(m.ExcludedTables) > 0:
		return "恢复完成，被剔除的凭据表（" + strings.Join(m.ExcludedTables, "、") + "）需重新配置"
	}
	return "恢复完成"
}

// List GET /api/system/backups — 备份清单（名字、大小、创建时间、源库、行数快照）。
func (h *SystemBackupHandler) List(c *gin.Context) {
	utils.Success(c, gin.H{"dir": h.backup.Dir(), "items": h.backup.List()})
}

// Create POST /api/system/backups — 创建备份。
// body: {"name": "zre-20261227-153000"(可选，默认时间戳), "no_blobs": false(可选，
// 排除 PG 大对象)}。响应 data 为 {name, size, path, manifest 摘要}。
func (h *SystemBackupHandler) Create(c *gin.Context) {
	var body struct {
		Name    string `json:"name"`
		NoBlobs bool   `json:"no_blobs"`
	}
	_ = c.ShouldBindJSON(&body)
	res, err := h.backup.Create(c.Request.Context(), body.Name, body.NoBlobs)
	if err != nil {
		if isBusyErr(err) {
			utils.Conflict(c, err.Error())
			return
		}
		utils.BadRequest(c, "备份失败: "+err.Error())
		return
	}
	utils.SuccessWithMessage(c, "备份已创建", gin.H{
		"name": res.Name,
		"size": res.Size,
		"path": res.Path,
		"manifest": gin.H{
			"created_at":        res.Manifest.CreatedAt.Format("2006-01-02 15:04:05"),
			"source":            res.Manifest.Source,
			"pg_dump_version":   res.Manifest.PgDumpVersion,
			"file_count":        len(res.Manifest.Files),
			"row_counts":        res.Manifest.RowCounts,
			"excluded_tables":   res.Manifest.ExcludedTables,
			"redacted_settings": res.Manifest.RedactedSettings,
			"settings_note":     res.Manifest.SettingsNote,
		},
	})
}

// Download GET /api/system/backups/:name/download — 流式下载备份文件。
// 名字校验（防路径穿越）+ 大小上限守卫在 service.OpenForDownload。
func (h *SystemBackupHandler) Download(c *gin.Context) {
	f, size, err := h.backup.OpenForDownload(c.Param("name"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			utils.NotFound(c, "备份不存在")
			return
		}
		utils.BadRequest(c, err.Error())
		return
	}
	defer f.Close()
	filename := filepath.Base(f.Name())
	c.Header("Content-Disposition", `attachment; filename="`+filename+`"`)
	c.DataFromReader(http.StatusOK, size, "application/octet-stream", f, nil)
}

// Restore POST /api/system/backups/restore — 从备份库恢复（破坏性）。
// body: {"name": "zre-…", "confirm": "RESTORE", "drop": false}。
// confirm 不是字面量 RESTORE 时拒绝执行（400）；恢复期间再次触发返回 409。
func (h *SystemBackupHandler) Restore(c *gin.Context) {
	var body struct {
		Name    string `json:"name"`
		Confirm string `json:"confirm"`
		Drop    bool   `json:"drop"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		utils.BadRequest(c, "请求体不合法: "+err.Error())
		return
	}
	if body.Confirm != "RESTORE" {
		// 恢复会覆盖目标库与文件卷，必须显式输入 RESTORE 表达知情确认。
		utils.BadRequest(c, "危险操作未确认：confirm 必须为字面量 \"RESTORE\" 才会执行恢复")
		return
	}
	res, err := h.backup.Restore(c.Request.Context(), service.RestoreOptions{Name: body.Name, Drop: body.Drop})
	if err != nil {
		if isBusyErr(err) {
			utils.Conflict(c, err.Error())
			return
		}
		utils.BadRequest(c, "恢复失败: "+err.Error())
		return
	}
	utils.SuccessWithMessage(c, restoreDoneMessage(res.Manifest), gin.H{
		"files_restored":    len(res.FilesRestored),
		"dirs_backed_up":    res.DirsBackedUp,
		"row_count_diffs":   res.RowCountDiffs,
		"excluded_tables":   res.Manifest.ExcludedTables,
		"redacted_settings": res.Manifest.RedactedSettings,
	})
}

// Upload POST /api/system/backups/upload — 上传备份文件（multipart: file，
// 可选表单字段 confirm）。multipart 总量上限 service.BackupMaxUploadBytes；
// 落盘前先完整校验归档（sha256 与 manifest 一致），损坏文件不进备份库。
// confirm === "RESTORE" 时校验通过后立即恢复（同一 confirm 门与互斥）；
// 否则只入库，响应返回备份名供后续 restore 调用。
func (h *SystemBackupHandler) Upload(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, service.BackupMaxUploadBytes)
	file, err := c.FormFile("file")
	if err != nil {
		utils.BadRequest(c, "缺少 file 字段（multipart/form-data）: "+err.Error())
		return
	}
	fh, err := file.Open()
	if err != nil {
		utils.BadRequest(c, "读取上传文件失败: "+err.Error())
		return
	}
	defer fh.Close()

	name, err := h.backup.SaveUpload(fh, file.Filename, service.BackupMaxUploadBytes)
	if err != nil {
		utils.BadRequest(c, "上传备份失败: "+err.Error())
		return
	}

	confirm := strings.TrimSpace(c.PostForm("confirm"))
	if confirm != "RESTORE" {
		utils.SuccessWithMessage(c, "备份已上传入库", gin.H{"name": name, "restored": false})
		return
	}
	// 上传即恢复：SaveUpload 落盘的是完整校验过的归档，Restore 按 Name 重开。
	res, err := h.backup.Restore(c.Request.Context(), service.RestoreOptions{Name: name})
	if err != nil {
		if isBusyErr(err) {
			utils.Conflict(c, err.Error())
			return
		}
		utils.BadRequest(c, "恢复失败: "+err.Error())
		return
	}
	utils.SuccessWithMessage(c, "备份已上传并恢复完成", gin.H{
		"name":           name,
		"restored":       true,
		"files_restored": len(res.FilesRestored),
		"dirs_backed_up": res.DirsBackedUp,
	})
}

package api

// 模板仓同步治理接口（2026-12-30，模板工坊「模板仓」页签）：状态视图 /
// 手动强制同步 / 同步间隔热调。同步本体在 master 进程的 kernel source.Manager
// 上（main 装配注入 service.TemplateSyncControl）；worker 进程无模板仓，
// 状态接口返回未装配。读 settings:read、写 settings:write（同步与 PoC 发布
// 同为对外拉取/推送域，间隔与触发都属运维动作）。

import (
	"context"
	"log"
	"strconv"
	"time"

	"github.com/c1ayooo/4zreark/service"
	"github.com/c1ayooo/4zreark/utils"
	"github.com/gin-gonic/gin"
)

type TemplateSyncHandler struct{}

func NewTemplateSyncHandler() *TemplateSyncHandler { return &TemplateSyncHandler{} }

// Status 同步状态与各目录落地计数。GET /api/template-sync/status
func (h *TemplateSyncHandler) Status(c *gin.Context) {
	ctrl := service.TemplateSyncController()
	if ctrl == nil {
		utils.Success(c, gin.H{"available": false})
		return
	}
	view := ctrl.View()
	ctx := c.Request.Context()
	settings, _ := service.LoadTemplateSyncSettings(ctx)
	view.IntervalMinutes = settings.IntervalMinutes

	// 各目录落地计数（模板仓 → 平台功能的四个落点）。
	r := defaultRepo()
	counts := gin.H{}
	if r != nil {
		if n, err := r.Fingerprints().CountBySource(ctx, "fingers-template"); err == nil {
			counts["fingers_rules"] = n
		}
		if n, err := r.Pocs().CountBySource(ctx, "directory"); err == nil {
			counts["pocs_curated"] = n
		}
		if n, err := r.Pocs().CountBySource(ctx, "mirror"); err == nil {
			counts["pocs_mirror"] = n
		}
		if n, err := r.Dictionaries().CountLearned(ctx); err == nil {
			counts["dicts_learned"] = n
		}
	}
	utils.Success(c, gin.H{
		"available": true,
		"sync":      view,
		"counts":    counts,
	})
}

// Trigger 手动强制同步（忽略 head 短路）。POST /api/template-sync/trigger
func (h *TemplateSyncHandler) Trigger(c *gin.Context) {
	ctrl := service.TemplateSyncController()
	if ctrl == nil {
		utils.Error(c, utils.ErrCodeDatabaseError, "本进程没有模板仓同步（仅 master/all 角色装配）")
		return
	}
	// 触发是异步感知动作：一趟可能跑数分钟（15000+ 文件镜像整扫），HTTP 不等——
	// 入控制面协程立即返回，状态卡轮询 Running/Phase 看进度，结论写进程日志。
	uid, name := publishActor(c)
	_ = repoLogOperation(c, uid, name, "模板仓手动同步", "force=true")
	service.GoSafe("template-sync-trigger", func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		if err := ctrl.TriggerForce(ctx); err != nil {
			log.Printf("[TemplateSync] 手动同步失败: %v", err)
			return
		}
		view := ctrl.View()
		log.Printf("[TemplateSync] 手动同步完成: commit %s", view.Commit)
	})
	utils.SuccessWithMessage(c, "同步已触发，状态卡可看进度", nil)
}

// SaveInterval 同步间隔热调（分钟）。PUT /api/template-sync/interval
func (h *TemplateSyncHandler) SaveInterval(c *gin.Context) {
	var body struct {
		IntervalMinutes int `json:"interval_minutes"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.IntervalMinutes <= 0 {
		utils.BadRequest(c, "参数错误：interval_minutes 必须为正整数（分钟）")
		return
	}
	if err := service.SaveTemplateSyncSettings(c.Request.Context(), service.TemplateSyncSettings{IntervalMinutes: body.IntervalMinutes}); err != nil {
		utils.InternalError(c, err.Error())
		return
	}
	uid, name := publishActor(c)
	_ = repoLogOperation(c, uid, name, "模板仓同步间隔调整", "minutes="+strconv.Itoa(body.IntervalMinutes))
	utils.SuccessWithMessage(c, "同步间隔已保存，下一拍生效", gin.H{"interval_minutes": body.IntervalMinutes})
}

package service

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/repo"
	"github.com/c1ayooo/4zreark/service/notify"
)

// 资产变更通知接入：判死（down）走 repo 钩子，恢复（reappear）在 VerifyService
// 事件落库处直调。IM 侧 critical=失联、info=恢复。所有资产变更通知统一走
// NotifyAssetChangeCooled 做 PG 兜底冷却（误报修复 P1）。

// notifyCooldownTTL 资产变更通知的兜底冷却时长：同 key 24h 内最多触达一次。
const notifyCooldownTTL = 24 * time.Hour

// assetNotifyCooldownKey 组装冷却 key：
//   - value 非空（资产级事件）：asset:{projectID}:{changeType}:{value}
//   - value 为空（项目级事件）：key 不含 asset 段，直接用 changeType——
//     此时调用方必须把项目维度拼进 changeType（如 collection:5:discovery_candidates），
//     否则会把不同项目的事件互相冷却掉。
func assetNotifyCooldownKey(projectID int64, changeType, value string) string {
	if value == "" {
		return changeType
	}
	return fmt.Sprintf("asset:%d:%s:%s", projectID, changeType, value)
}

// NotifyAssetChangeCooled 带 PG 兜底冷却的资产变更通知：拿到冷却名额才真正
// 进入通知漏斗。无库（worker / 自检失败）或冷却判定出错时退化为直接发送——
// 冷却的目的是压误报，宁可重复不能漏报。
func NotifyAssetChangeCooled(projectID int64, changeType, value string, level notify.NotifyLevel, title, content string, extra map[string]interface{}) {
	key := assetNotifyCooldownKey(projectID, changeType, value)
	if r := repo.Default(); r != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		acquired, err := r.NotifyCooldowns().Acquire(ctx, key, notifyCooldownTTL)
		cancel()
		if err != nil {
			log.Printf("[Notify] 冷却判定失败（key=%s），按未冷却发送: %v", key, err)
		} else if !acquired {
			return
		}
	}
	notify.GetGlobalManager().NotifyAssetChangeWithLevel(level, title, content, extra)
}

// InstallSiteDownNotifyHook 把站点判死接入通知漏斗（critical 级）。
// master 启动时安装一次；worker 不安装、不发通知。
func InstallSiteDownNotifyHook() {
	repo.OnSiteDown = func(projectID, siteID int64, value, reason string) {
		if ever, err := siteEverVerified(siteID); err == nil && !ever {
			// 从未验证成功过的站点（典型是候选接受后自动建的死站）不发 critical：
			// 「没活过」不是「挂了」，判死只落事件留痕，IM 不打扰（P1.4）。
			// 查询出错时按「发过」处理：闸门压误报，不能压掉真告警。
			log.Printf("[SiteDown] %s (site=%d) 从未验证成功（verified_at 为空），只落 down 事件不发通知", value, siteID)
			return
		}
		content := fmt.Sprintf("**资产**: %s\n**失败原因**: %s\n连续探测失败达到阈值，已标记失联；恢复后会再通知。",
			value, connectivityReasonLabel(reason))
		if siteSuspectedBlocked(siteID) {
			// 封锁推断由 repo 写进 down 事件的 after.suspected_block，
			// 通知侧按事件内容判定追加文案，不改 OnSiteDown 签名（P4.3）。
			content += "\n（疑似出口被封锁，非确认死亡）"
		}
		NotifyAssetChangeCooled(projectID, "down", value, notify.NotifyLevelCritical, "资产失联", content,
			map[string]interface{}{
				"link":       fmt.Sprintf("/assets/%d", siteID),
				"site_id":    siteID,
				"project_id": projectID,
			})
	}
}

// NotifySiteReappear 失联资产恢复通知（info 级）。调用方自带带超时的 ctx。
func NotifySiteReappear(ctx context.Context, siteID int64, prevState string) {
	host, err := repo.NewAssetRepo().SiteHost(ctx, siteID)
	if err != nil {
		host = ""
	}
	projectID, _ := repo.NewAssetRepo().SiteProjectID(ctx, siteID)
	content := fmt.Sprintf("**资产**: %s\n已从「%s」恢复可达。", host, stateLabelCN(prevState))
	if host == "" {
		// host 查不到时不走冷却：空 value 会被当成项目级事件，把全项目
		// 的恢复通知互相冷却掉
		notify.GetGlobalManager().NotifyAssetChangeWithLevel(
			notify.NotifyLevelInfo, "失联资产恢复", content,
			map[string]interface{}{
				"link":    fmt.Sprintf("/assets/%d", siteID),
				"site_id": siteID,
			})
		return
	}
	NotifyAssetChangeCooled(projectID, "reappear", host, notify.NotifyLevelInfo, "失联资产恢复", content,
		map[string]interface{}{
			"link":       fmt.Sprintf("/assets/%d", siteID),
			"site_id":    siteID,
			"project_id": projectID,
		})
}

// siteEverVerified 站点是否验证成功过（sites.verified_at 非空——reachable
// 判定命中时才写）。查询失败按 true 处理：宁可多发不漏报。
func siteEverVerified(siteID int64) (bool, error) {
	r := repo.Default()
	if r == nil {
		return true, fmt.Errorf("数据层未初始化")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var verifiedAt *time.Time
	if err := r.Pool().QueryRow(ctx,
		`select verified_at from sites where id = $1`, siteID).Scan(&verifiedAt); err != nil {
		return true, err
	}
	return verifiedAt != nil, nil
}

// siteSuspectedBlocked 读该站点最近一条 down 事件的 after.suspected_block。
// 读不到 / 解不开一律按 false 处理（不追加文案）。
func siteSuspectedBlocked(siteID int64) bool {
	r := repo.Default()
	if r == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var after []byte
	if err := r.Pool().QueryRow(ctx, `
select after from asset_events
 where site_id = $1 and event_type = 'down'
 order by id desc limit 1`, siteID).Scan(&after); err != nil {
		return false
	}
	var m map[string]any
	if err := json.Unmarshal(after, &m); err != nil {
		return false
	}
	b, _ := m["suspected_block"].(bool)
	return b
}

// connectivityReasonLabel 把探测失败原因码翻译成人话；未知码原样透出。
func connectivityReasonLabel(reason string) string {
	switch strings.TrimSpace(reason) {
	case "":
		return "未知"
	case "http_5xx", "5xx":
		return "服务端 5xx 错误"
	case "timeout":
		return "连接超时"
	case "conn_refused", "refused":
		return "连接被拒绝"
	case "dns_fail", "nxdomain":
		return "域名解析失败"
	default:
		return reason
	}
}

func stateLabelCN(state string) string {
	switch state {
	case "lost":
		return "失联"
	case "archived":
		return "已归档"
	default:
		if state == "" {
			return "未知状态"
		}
		return state
	}
}

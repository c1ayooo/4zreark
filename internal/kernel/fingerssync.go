package kernel

// fingers 快照仓（c1ayooo/fingers）同步：与模板仓同一条 source.Manager 通道，
// 但换入校验不接 template.Validate——这个仓不是模板仓，唯一事实文件是
// resources/fingers_http.json.gz，换入前只做「文件存在且是有效 gzip」的轻校验；
// 内容解析与规则翻译在 service.SyncFingersSnapshot（解析失败不换树，旧规则继续可用）。
//
// 为什么运行期同步（2026-12-25）：出厂快照 go:embed 钉在二进制里，只有发版才更新；
// 接上本通道后 fingers 库的 HTTP 指纹随 commit 热更新入库（source='fingers'），
// embed 快照降级为首次启动 / 断网时的兜底基线。

import (
	"compress/gzip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/c1ayooo/4zrecon/source"
)

// fingersSnapshotRelPath fingers 仓里快照文件的相对路径（仓库根起算）。
const fingersSnapshotRelPath = "resources" + string(os.PathSeparator) + "fingers_http.json.gz"

// DefaultFingersRoot 返回 fingers 快照仓本地同步根：ZRE_FINGERS_DIR 覆盖，默认
// data/fingers——与模板仓根（data/recon）分开，两棵树互不干扰。
func DefaultFingersRoot() string {
	if p := strings.TrimSpace(os.Getenv("ZRE_FINGERS_DIR")); p != "" {
		return p
	}
	return filepath.Join("data", "fingers")
}

// FingersSnapshotPath 换入后的快照文件路径（不判存在）。
func FingersSnapshotPath(root string) string {
	return filepath.Join(root, "tree", "resources", "fingers_http.json.gz")
}

// NewFingersSync 建 fingers 快照仓的 source.Manager。audit 语义同模板仓：
// internal 层不 import repo，装配层传 nil 或注入 operation_logs 写入。
func NewFingersSync(ctx context.Context, root string, audit func(action, note string) error) (*source.Manager, error) {
	mgr, err := source.New(ctx, root, validateFingersTree, audit)
	if err != nil {
		return nil, fmt.Errorf("初始化 fingers 快照仓同步失败: %w", err)
	}
	return mgr, nil
}

// validateFingersTree 换入前守门：快照文件存在且 gzip 头可读。完整解析留给
// 换入后的消费方（SyncFingersSnapshot），这里只挡「仓库根本没有快照」的提交。
// 注意 validate 收到的是解包目录（仓库内容直接在根下，tree/ 一层是换入后才有的），
// 所以这里不带 tree 段——上一版多带了一层，导致换入前校验永远 404 式失败。
func validateFingersTree(dir string) error {
	f, err := os.Open(filepath.Join(dir, "resources", "fingers_http.json.gz"))
	if err != nil {
		return fmt.Errorf("fingers 快照缺失（%s）: %w", fingersSnapshotRelPath, err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("fingers 快照不是有效 gzip: %w", err)
	}
	return gz.Close()
}

// FingersSyncConfig 组装 fingers 快照仓的一趟同步配置（复用模板仓的通用结构）。
func FingersSyncConfig(repo, ref, token, proxy string, interval time.Duration) source.Config {
	return source.Config{
		Repo:     repo,
		Ref:      ref,
		Token:    token,
		Proxy:    proxy,
		Interval: interval,
	}
}

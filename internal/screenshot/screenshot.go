// Package screenshot 站点截图能力：把一个站点 URL 渲染成 PNG 并按内容
// 寻址落盘（data/screenshots/<sha256>.png，ZRE_SCREENSHOT_DIR 覆盖）。
//
// 为什么不引第三方截图库：go-rod 已是平台依赖（报告渲染/SPA 爬虫/扫码登录
// 共用），截图只是它 Page.Screenshot 的一个调用点；GitHub 上的专用截图服务
// （gowitness、capture 之类）自带存储与队列形态，与平台「能力包不持状态、
// 编排在 service」的分层不符，不值得为此多背一个二进制依赖。
//
// 浏览器复用：internal/browser 只负责找 Chrome 二进制（FindChrome 进程级
// 缓存），rod 实例在这里懒加载共享——每个进程一个无头 Chrome，多张截图
// 复用同一实例（单站点截图一次冷启动约 1s，流水线预算 50 张时差距明显）；
// 实例随进程退出回收，不挂优雅停机链（Chrome 是子进程，父进程退出即随之终止）。
//
// 出站安全：目标 URL 只接受 http/https，且先过 safehttp.CheckHost(ModeScan)
// ——环回 / 链路本地（云元数据）/ CGNAT 一律拒绝，与平台其他探测通道同一
// 守卫；页面内的二次出站（图片/脚本）属站点渲染的正常行为，浏览器继承
// 平台环境变量代理的策略与 SPA 爬虫一致。
package screenshot

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zreark/internal/browser"
	"github.com/c1ayooo/4zreark/internal/safehttp"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
)

// SettingKeyEnabled 截图开关在 app_settings 里的键。默认关（章程 §2.4：
// 会主动触达目标的能力默认 off）；手动截图与流水线钩子共用这一个键。
const SettingKeyEnabled = "assets.screenshot.enabled"

// BudgetPerTask 流水线钩子的单任务站点预算：截图比探活贵两个量级
// （要跑 JS、等渲染），预算封顶避免大任务把无头浏览器变成新的瓶颈。
const BudgetPerTask = 50

// 默认视口与超时：1280x800 是桌面站的主流最小视口；30s 覆盖慢站渲染。
const (
	defaultWidth  = 1280
	defaultHeight = 800
	capTimeout    = 30 * time.Second
	// maxConcurrent 同一进程并发的截图页数上限：一个 Chrome 实例开太多
	// 标签页内存放大明显，2 个足以覆盖「手动单张 + 钩子小并发」。
	maxConcurrent = 2
)

// Result 一次截图的产物。
type Result struct {
	SHA256 string `json:"sha256"` // 内容寻址引用（sites.screenshot_sha256 存它）
	Size   int    `json:"size_bytes"`
}

// Dir 截图落盘目录（data/screenshots，ZRE_SCREENSHOT_DIR 覆盖）。
func Dir() string {
	if p := strings.TrimSpace(os.Getenv("ZRE_SCREENSHOT_DIR")); p != "" {
		return p
	}
	return filepath.Join("data", "screenshots")
}

// slots 全局并发槽：手动端点与流水线钩子共享同一进程内配额。
var slots = make(chan struct{}, maxConcurrent)

// browserMu 保护共享 rod 实例的懒加载与坏实例替换。
var (
	browserMu sync.Mutex
	rodShared *rod.Browser
)

// sharedBrowser 返回可用的共享无头浏览器；实例失活时重建一次。
func sharedBrowser() (*rod.Browser, error) {
	browserMu.Lock()
	defer browserMu.Unlock()

	if rodShared != nil {
		return rodShared, nil
	}
	bin := browser.FindChrome()
	if bin == "" {
		return nil, browser.MissingError("站点截图")
	}
	// 启动参数对齐 qrlogin（平台唯一另一处常驻 rod 用法）：无沙箱（容器内
	// 必需）、忽略证书错误（扫描目标大量自签）、不继承环境代理（平台进程
	// 被注入 HTTP(S)_PROXY 时浏览器会替内网目标走代理，然后超时）。
	l := launcher.New().Bin(bin).Set("no-sandbox").Set("disable-gpu").
		Set("ignore-certificate-errors").Headless(true).
		Set("no-proxy-server").Set("disable-crashpad").Set("disable-dev-shm-usage")
	u, err := l.Launch()
	if err != nil {
		return nil, fmt.Errorf("浏览器启动失败: %w", err)
	}
	b := rod.New().ControlURL(u)
	if err := b.Connect(); err != nil {
		return nil, fmt.Errorf("浏览器连接失败: %w", err)
	}
	rodShared = b
	return b, nil
}

// dropBrowser 实例坏掉时丢弃缓存，下次调用重建。
func dropBrowser() {
	browserMu.Lock()
	defer browserMu.Unlock()
	_ = rodShared.Close()
	rodShared = nil
}

// Capture 渲染 rawURL 并截图落盘。返回 sha256 引用；同一内容的重复截图
// 直接复用已有文件（内容寻址，天然去重）。
func Capture(ctx context.Context, rawURL string) (*Result, error) {
	target, err := normalizeTarget(rawURL)
	if err != nil {
		return nil, err
	}

	b, err := sharedBrowser()
	if err != nil {
		return nil, err
	}

	png, err := render(ctx, b, target)
	if err != nil {
		// 实例可能已被坏页面弄死（目标崩溃、内存不足）：重建后重试一次。
		dropBrowser()
		b, err = sharedBrowser()
		if err != nil {
			return nil, err
		}
		png, err = render(ctx, b, target)
		if err != nil {
			return nil, err
		}
	}

	sum := sha256.Sum256(png)
	sha := hex.EncodeToString(sum[:])
	if err := store(sha, png); err != nil {
		return nil, err
	}
	return &Result{SHA256: sha, Size: len(png)}, nil
}

// Read 按 sha256 读回截图字节（GET 端点用）。sha 必须是 64 位小写十六进制，
// 其他形态一律拒绝（内容寻址没有路径自由度，防呆即防遍历）。
func Read(sha string) ([]byte, error) {
	if !isSHA256(sha) {
		return nil, fmt.Errorf("非法截图引用")
	}
	data, err := os.ReadFile(filepath.Join(Dir(), sha+".png"))
	if err != nil {
		return nil, fmt.Errorf("截图不存在或已清理")
	}
	return data, nil
}

// normalizeTarget 校验并规范化截图目标：http/https 之外（file:、data: 等）
// 一律拒绝；主机过 safehttp 环回/元数据守卫。
func normalizeTarget(rawURL string) (string, error) {
	rawURL = strings.TrimSpace(rawURL)
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("截图目标不是合法 URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("截图目标仅支持 http/https")
	}
	if err := safehttp.CheckHost(safehttp.ModeScan, u.Hostname()); err != nil {
		return "", err
	}
	return u.String(), nil
}

// render 打开页面、等渲染、截图。两段等待都尽力而为：WaitLoad 失败
// （部分 SPA 永不触发 load）不放弃，WaitIdle 再等一小段网络空闲就拍。
func render(ctx context.Context, b *rod.Browser, target string) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case slots <- struct{}{}:
	}
	defer func() { <-slots }()

	pageCtx, cancel := context.WithTimeout(ctx, capTimeout)
	defer cancel()

	p, err := b.Page(proto.TargetCreateTarget{})
	if err != nil {
		return nil, fmt.Errorf("打开浏览器页失败: %w", err)
	}
	defer func() { _ = p.Close() }()
	p = p.Context(pageCtx)

	if err := p.SetViewport(&proto.EmulationSetDeviceMetricsOverride{
		Width:             defaultWidth,
		Height:            defaultHeight,
		DeviceScaleFactor: 1,
		Mobile:            false,
	}); err != nil {
		return nil, fmt.Errorf("设置视口失败: %w", err)
	}

	if err := p.Navigate(target); err != nil {
		return nil, fmt.Errorf("打开站点失败: %w", err)
	}
	// load 事件没来也要拍：截图的价值在「当时长什么样」，半渲染页也有证据价值。
	_ = p.WaitLoad()
	_ = p.WaitIdle(8 * time.Second)

	png, err := p.Screenshot(false, &proto.PageCaptureScreenshot{Format: proto.PageCaptureScreenshotFormatPng})
	if err != nil {
		return nil, fmt.Errorf("截图失败: %w", err)
	}
	return png, nil
}

// store 原子落盘：临时文件 + rename，避免并发写同一 sha 时读到半个文件。
func store(sha string, png []byte) error {
	dir := Dir()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("创建截图目录失败: %w", err)
	}
	final := filepath.Join(dir, sha+".png")
	if _, err := os.Stat(final); err == nil {
		return nil // 内容寻址：已有同内容文件，直接复用
	}
	tmp, err := os.CreateTemp(dir, ".cap-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(png); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, final); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	log.Printf("[screenshot] 已保存 %s（%d 字节）", sha, len(png))
	return nil
}

// isSHA256 只认 64 位小写十六进制。
func isSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

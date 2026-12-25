package service

// 发布配置（模板仓发布专用）：独立令牌 + 仓址。2026-12-25 应用户要求把发布
// 凭据从「与 GitHub 监控共用一条取法」拆成独立配置——监控令牌池面向只读的
// 泄露监控，发布令牌要有 repo 写权限，权限面不同，不该共用。
//
// 令牌解析优先级：vuln_intel_settings 的 publish.github_token（secretbox
// AES-256-GCM 密文，与监控令牌池同一加密机制）→ ZRE_PUBLISH_TOKEN 环境变量
// → kernel.GithubToken()（既有回退，保证未配置专用令牌时 PoC 发布不受影响）。
// 令牌只进 git http.extraheader 与 GitHub API 调用头，不落日志、不回显，
// 界面只显示掩码（硬规则 6）。
//
// 仓址复用既有键 poc_publish.repo / poc_publish.ref（发布通道共用，缺省
// c1ayooo/4zrecon-template @ main）；写入走 settings 表，运行期生效。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/c1ayooo/4zreark/internal/kernel"
	"github.com/c1ayooo/4zreark/internal/outbound"
	"github.com/c1ayooo/4zreark/internal/secretbox"
	"github.com/c1ayooo/4zreark/repo"
)

const publishTokenSettingKey = "publish.github_token"

// PublishToken 解析发布凭据（原 template_publisher 的同名单参函数升级为
// 三级回退；缺省仍与 kernel.GithubToken 同源）。
func PublishToken(ctx context.Context) string {
	if t := publishTokenFromSettings(ctx); t != "" {
		return t
	}
	if t := strings.TrimSpace(os.Getenv("ZRE_PUBLISH_TOKEN")); t != "" {
		return t
	}
	return kernel.GithubToken()
}

// PublishTokenSource 返回当前生效令牌的来源（配置界面展示用）。
func PublishTokenSource(ctx context.Context) string {
	if publishTokenFromSettings(ctx) != "" {
		return "settings"
	}
	if strings.TrimSpace(os.Getenv("ZRE_PUBLISH_TOKEN")) != "" {
		return "env"
	}
	return "fallback"
}

func publishTokenFromSettings(ctx context.Context) string {
	r := repo.Default()
	if r == nil {
		return ""
	}
	st, err := r.Intels().GetSettings(ctx)
	if err != nil {
		return ""
	}
	cipher := strings.TrimSpace(st[publishTokenSettingKey])
	if cipher == "" {
		return ""
	}
	plain, err := secretbox.DecryptText(cipher)
	if err != nil {
		log.Printf("[publish-config] 发布令牌解密失败（secretbox 密钥缺失或密文损坏），回退环境变量: %v", err)
		return ""
	}
	return strings.TrimSpace(plain)
}

// PublishConfigView 是发布配置的对外视图：令牌只给掩码与来源，绝不给值。
type PublishConfigView struct {
	Enabled     bool   `json:"enabled"`
	Repo        string `json:"repo"`
	Ref         string `json:"ref"`
	RepoDefault string `json:"repo_default"`
	RefDefault  string `json:"ref_default"`
	TokenSet    bool   `json:"token_set"`
	TokenMasked string `json:"token_masked,omitempty"`
	TokenSource string `json:"token_source"` // settings / env / fallback
}

func maskToken(t string) string {
	t = strings.TrimSpace(t)
	if t == "" {
		return ""
	}
	if len(t) <= 8 {
		return "****"
	}
	return t[:4] + "****" + t[len(t)-4:]
}

// GetPublishConfig 读取生效配置（repo/ref 取配置值，缺省值一并提供给前端占位）。
func GetPublishConfig(ctx context.Context) (*PublishConfigView, error) {
	r := repo.Default()
	if r == nil {
		return nil, errors.New("数据层未初始化")
	}
	st, err := r.Intels().GetSettings(ctx)
	if err != nil {
		return nil, err
	}
	repoName := firstNonEmptyString(st["poc_publish.repo"], st["intel.publish.repo"], pocPublishDefaultRepo)
	ref := firstNonEmptyString(st["poc_publish.ref"], st["intel.publish.ref"], pocPublishDefaultRef)
	token := PublishToken(ctx)
	return &PublishConfigView{
		Enabled:     st["poc_publish.enabled"] == "true" || st["intel.publish.enabled"] == "true",
		Repo:        repoName,
		Ref:         ref,
		RepoDefault: pocPublishDefaultRepo,
		RefDefault:  pocPublishDefaultRef,
		TokenSet:    token != "",
		TokenMasked: maskToken(token),
		TokenSource: PublishTokenSource(ctx),
	}, nil
}

// SetPublishConfig 写发布配置：repo/ref 原样进 settings（owner/name 形态校验），
// token 用 secretbox 加密后落库（clearToken=true 时删除配置键回退环境变量）。
// 调用方负责审计（handler 写 operation_logs）。
func SetPublishConfig(ctx context.Context, repoName, ref, token string, clearToken bool) error {
	r := repo.Default()
	if r == nil {
		return errors.New("数据层未初始化")
	}
	if repoName != "" {
		repoName = strings.TrimSpace(repoName)
		if !publishRepoNameRe.MatchString(repoName) {
			return errors.New("仓址格式应为 owner/name（仅字母数字、点、横线、下划线）")
		}
		if err := r.Intels().SetSetting(ctx, "poc_publish.repo", repoName); err != nil {
			return err
		}
	}
	if ref != "" {
		ref = strings.TrimSpace(ref)
		if !publishRepoNameRe.MatchString(ref) {
			return errors.New("分支名格式不合法")
		}
		if err := r.Intels().SetSetting(ctx, "poc_publish.ref", ref); err != nil {
			return err
		}
	}
	if clearToken {
		if err := r.Intels().DeleteSetting(ctx, publishTokenSettingKey); err != nil {
			return err
		}
		log.Printf("[publish-config] 发布令牌已清除，回退环境变量/内置回退")
		return nil
	}
	if token != "" {
		token = strings.TrimSpace(token)
		if !secretbox.HasKey() {
			return errors.New("secretbox 密钥未配置（ZRE_SECRET_KEY），无法加密落库；请改用 ZRE_PUBLISH_TOKEN 环境变量")
		}
		cipher, err := secretbox.EncryptText(token)
		if err != nil {
			return fmt.Errorf("发布令牌加密失败: %w", err)
		}
		if err := r.Intels().SetSetting(ctx, publishTokenSettingKey, cipher); err != nil {
			return err
		}
		log.Printf("[publish-config] 发布令牌已更新（secretbox 加密落库）")
	}
	return nil
}

// VerifyPublishToken 拿当前生效令牌调一次 GitHub /user，验证有效性。
// 走 intel 模块的出站代理；令牌只进请求头。
func VerifyPublishToken(ctx context.Context) (string, error) {
	token := PublishToken(ctx)
	if token == "" {
		return "", errors.New("发布令牌未配置")
	}
	tr := &http.Transport{}
	if proxy := outbound.ProxyURLFor("intel"); proxy != "" {
		if u, err := url.Parse(proxy); err == nil {
			tr.Proxy = http.ProxyURL(u)
		}
	}
	client := &http.Client{Timeout: 15 * time.Second, Transport: tr}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/user", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "4zreark-publish/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("GitHub 请求失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		var body struct {
			Login string `json:"login"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&body)
		return "令牌有效（账号 " + body.Login + "）", nil
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return "", errors.New("令牌无效或已过期（GitHub 401）")
	}
	return "", fmt.Errorf("GitHub 返回 %d，请检查令牌权限（发布需要 repo 写权限）", resp.StatusCode)
}

// publishRepoNameRe owner/name 与分支名的宽松形态校验（Git 引用安全子集）。
var publishRepoNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,120}$`)

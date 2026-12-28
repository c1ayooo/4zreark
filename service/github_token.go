package service

// 统一 GitHub 取号入口（硬规则 6：明文不落日志、不回显、界面只显示掩码）。
//
// 历史上取号散在六处、各自认一套来源（环境变量 / sources 表 github 凭据 /
// app_settings 旧池 / github_token_pool 统一池 / 监控项目 token），同一部署里
// 「这里配了、那边看不见」。本文件是唯一取号入口：全部链路只许经
// ResolveGitHubToken，按用途写死三档取号顺序——
//
//	repo_access 仓库访问令牌（权限较大、单条不轮换）：模板仓/指纹仓同步、
//	             内核 NVD/KEV/GHSA/EPSS/PoC 同步、高危待捕检索、工具运行时自更新。
//	             ZRE_GITHUB_TOKEN → ~/.config/4zrecon/github.env 的 GH_TOKEN
//	             → app_settings 键 github.repo_token（secretbox 密文解出）。
//	search       检索配额（按号计费，宜轮换）：泄露监控轮询、dork 即时检索、
//	             情报 PoC 富化、载体 tarball 下载与 HEAD 查询、仓库种子展开。
//	             GITHUB_TOKEN（显式覆盖）→ 检索池 Pool.Pick（按剩余配额轮换）
//	             → repo_access 整条链兜底。
//	git_auth     哨兵 mirror clone/fetch 的 git http.extraheader：检索池 rr 轮转
//	             （全部启用号均摊，不看配额——git clone 不受 API 配额影响）
//	             → repo_access 整条链兜底 → 空串（哨兵回匿名克隆，行为同现状）。
//
// 有意不改的链路：publish_config.go / template_publisher.go（发布令牌独立，
// 写权限与检索令牌分离）、system_update 的 ghGet（匿名访问 release 列表，无 token）。
//
// 依赖注入：internal 包不 import service，内核与 toolruntime 的取号由 main.go
// 在装配期注入（KernelSyncConfig.GitHubToken / toolruntime.SetGitHubTokenFn）。
// 日志只打来源枚举（GitHubTokenSource 的返回值），不打值。

import (
	"context"
	"log"
	"os"
	"strings"

	"github.com/c1ayooo/4zreark/internal/kernel"
	"github.com/c1ayooo/4zreark/internal/secretbox"
	"github.com/c1ayooo/4zreark/repo"
)

// GitHubTokenPurpose 取号用途（决定走哪条写死的取号顺序）。
type GitHubTokenPurpose string

const (
	// GitHubTokenRepoAccess 仓库访问令牌：模板仓/指纹仓同步、内核同步、高危待捕、工具自更新。
	GitHubTokenRepoAccess GitHubTokenPurpose = "repo_access"
	// GitHubTokenSearch 检索配额：泄露监控、dork 检索、PoC 富化与载体下载、仓库种子展开。
	GitHubTokenSearch GitHubTokenPurpose = "search"
	// GitHubTokenGitAuth 哨兵 git 认证（mirror clone/fetch 的 http.extraheader）。
	GitHubTokenGitAuth GitHubTokenPurpose = "git_auth"
)

// 来源枚举（GitHubTokenSource 返回值；设置界面据此显示徽标，日志只打枚举）。
const (
	ghSourceEnvZRE    = "env_zre"   // 环境变量 ZRE_GITHUB_TOKEN
	ghSourceEnvGhEnv  = "env_ghenv" // ~/.config/4zrecon/github.env 的 GH_TOKEN
	ghSourceEnvSearch = "env_search"
	ghSourcePool      = "pool" // 检索池 github_token_pool
	ghSourceDB        = "db"   // app_settings 键 github.repo_token
)

// ghRepoTokenSettingKey 库内仓库访问令牌的设置键；值是 secretbox.EncryptText 密文
// （JSON string）。环境变量永远盖过库内值（取号顺序即权威）。
const ghRepoTokenSettingKey = "github.repo_token"

// ghTokenDeps 是取号链的测试缝：生产默认值见下方字面量，测试替换后必须
// t.Cleanup 还原原值。涉及本缝的用例一律放 service 包内测试文件（本仓惯例
// package service）；api 与 test 包不得引用。
var ghTokenDeps = struct {
	envRepo   func() string
	envFile   func() string
	envSearch func() string
	dbRepo    func(context.Context) string
	poolPick  func(context.Context) string
	poolRR    func(context.Context) string
}{
	// envRepo repo_access 第一腿：环境变量永远优先（容器部署的主配置面）。
	envRepo: func() string { return strings.TrimSpace(os.Getenv("ZRE_GITHUB_TOKEN")) },
	// envFile repo_access 第二腿：4zrecon 内核惯例的 github.env 文件。
	envFile: kernel.GithubEnvFileToken,
	// envSearch search 第一腿：显式覆盖（GITHUB_TOKEN）。
	envSearch: func() string { return strings.TrimSpace(os.Getenv("GITHUB_TOKEN")) },
	// dbRepo repo_access 第三腿：库内令牌。repo.Default()==nil 直接回空——
	// 否则 Settings().Get 在 nil 连接池上 panic（worker 无库 / 离线自检场景）；
	// 与 PickGitHubToken 的 store==nil 守卫同款语义。
	dbRepo: ghRepoTokenFromDB,
	// poolPick search 第二腿：检索池按剩余配额轮换。带 nil 守卫闭包——
	// initGitHubTokenPool 在无库 / 建表失败时返回 (nil, nil)，而 Pool.Pick
	// 首行即 p.store.List，无 nil 接收者守卫，裸调会在池未就绪的部署上 panic。
	poolPick: func(ctx context.Context) string {
		if p := GitHubTokenPool(); p != nil {
			return p.Pick(ctx)
		}
		return ""
	},
	// poolRR git_auth 第一腿：检索池 rr 轮转（内部自有 store==nil 守卫）。
	poolRR: PickGitHubToken,
}

// ghRepoTokenFromDB 读 app_settings 键 github.repo_token 并解出明文。
// 读失败（含库未就绪等场景）与解密失败一律打日志回空、按未配置处理；
// 日志只打错误不含值（硬规则 6）。
func ghRepoTokenFromDB(ctx context.Context) string {
	r := repo.Default()
	if r == nil {
		return ""
	}
	var cipher string
	found, err := r.Settings().Get(ctx, ghRepoTokenSettingKey, &cipher)
	if err != nil {
		log.Printf("[GitHubTokens] 读取库内仓库访问令牌失败（按未配置处理）: %v", err)
		return ""
	}
	if !found {
		return ""
	}
	cipher = strings.TrimSpace(cipher)
	if cipher == "" {
		return ""
	}
	plain, err := secretbox.DecryptText(cipher)
	if err != nil {
		log.Printf("[GitHubTokens] 解密库内仓库访问令牌失败（按未配置处理）: %v", err)
		return ""
	}
	return strings.TrimSpace(plain)
}

// resolveRepoAccessChain 仓库访问令牌三腿链（envRepo → envFile → dbRepo），
// 返回 (明文, 来源枚举)。三腿全空回 ("", "")。
func resolveRepoAccessChain(ctx context.Context) (string, string) {
	if tok := ghTokenDeps.envRepo(); tok != "" {
		return tok, ghSourceEnvZRE
	}
	if tok := ghTokenDeps.envFile(); tok != "" {
		return tok, ghSourceEnvGhEnv
	}
	if tok := ghTokenDeps.dbRepo(ctx); tok != "" {
		return tok, ghSourceDB
	}
	return "", ""
}

// resolveGitHubToken 按用途解析，返回 (明文, 来源枚举)。search / git_auth 兜底
// 命中仓库令牌链时，来源逐腿报真实来源（env_zre / env_ghenv / db）。
func resolveGitHubToken(ctx context.Context, purpose GitHubTokenPurpose) (string, string) {
	switch purpose {
	case GitHubTokenRepoAccess:
		return resolveRepoAccessChain(ctx)
	case GitHubTokenSearch:
		if tok := ghTokenDeps.envSearch(); tok != "" {
			return tok, ghSourceEnvSearch
		}
		if tok := ghTokenDeps.poolPick(ctx); tok != "" {
			return tok, ghSourcePool
		}
		return resolveRepoAccessChain(ctx)
	case GitHubTokenGitAuth:
		if tok := ghTokenDeps.poolRR(ctx); tok != "" {
			return tok, ghSourcePool
		}
		return resolveRepoAccessChain(ctx)
	default:
		return "", ""
	}
}

// ResolveGitHubToken 按用途取号；取不到返回空串。全部既有链路只许经此函数。
func ResolveGitHubToken(ctx context.Context, purpose GitHubTokenPurpose) string {
	tok, _ := resolveGitHubToken(ctx, purpose)
	return tok
}

// GitHubTokenSource 返回最近一次按该用途取号会命中的来源枚举
// （"env_zre"|"env_ghenv"|"env_search"|"pool"|"db"|""），供设置界面展示来源。
func GitHubTokenSource(ctx context.Context, purpose GitHubTokenPurpose) string {
	_, src := resolveGitHubToken(ctx, purpose)
	return src
}

// RepoTokenDisplay 仓库访问令牌的展示组装（设置页「仓库访问令牌」卡，
// /api/github/repo-token）：
//
//   - configured：三腿是否任一非空；
//   - masked：生效腿明文的前 4 ＋ … ＋ 后 4（与 internal/githubtokens.maskToken
//     同款语义，过短整体打码）；
//   - source：生效腿的来源枚举（"env_zre"|"env_ghenv"|"db"|""）。
//
// masked 与 source 同源于实际产出明文的那一腿——「只配环境变量」显示 env
// 徽标、「环境变量与库内并存」时库内值被环境变量盖过，这里如实报生效腿，
// 而不是把 db 腿另拆一份展示（展示口径必须与取号口径一致，否则管理员会
// 误以为改库内值能立刻生效）。三腿全空回 (false, "", "")。明文不出函数
// （硬规则 6）。展示逐腿走 ghTokenDeps 测试缝，与 ResolveGitHubToken 共用
// resolveRepoAccessChain，保证「所见即所取」。
func RepoTokenDisplay(ctx context.Context) (bool, string, string) {
	plaintext, source := resolveRepoAccessChain(ctx)
	if plaintext == "" {
		return false, "", ""
	}
	return true, maskGitHubToken(plaintext), source
}

// maskGitHubToken 前 4 ＋ … ＋ 后 4 掩码；长度不足以露出首尾时整体打码，
// 避免短令牌被掩码字段几乎完整泄露（与 internal/githubtokens.maskToken 同款
// 语义；该函数未导出且 internal 不得反向依赖本包，故在 service 内同语义实现）。
func maskGitHubToken(token string) string {
	if len(token) <= 8 {
		return "****"
	}
	return token[:4] + "…" + token[len(token)-4:]
}

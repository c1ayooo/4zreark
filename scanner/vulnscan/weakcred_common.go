// weakcred_common.go 弱口令凭据迭代的共享逻辑（纯函数，可测）。
//
// 口径（本组实现统一约束）：
//   - 每次尝试带超时（由各 try 实现落实，超时值统一取 s.Timeout）；
//   - 每目标尝试次数封顶（weakCredDefaultMaxAttempts）；
//   - 命中即停——默认字典很小（无 vuln.yaml 时仅 admin/root/test/user ×
//     admin/123456/password/root/test ≈ 20 组），不需要跑完整个笛卡尔积；
//   - 网络层失败（attemptNet）与认证失败（attemptAuthFail）区分：只有
//     attemptAuthed 构成弱口令证据，网络失败/握手失败都不算。
//
// 默认关闭（硬规则 4）：本包的爆破能力只被 weakpwd 手动通道
// （POST /api/scan/weakpwd、MCP scan_weak_password）与流水线 WeakCred
// 模块调用；前者逐次显式触发，后者仅 scan_types 显式勾选 weak_pwd/bruteforce
// 的任务装配（见 pipeline.ModuleSetFromScanTypes），「信息收集」预设与
// DefaultPipelineConfig 均不启用。
package vulnscan

// attemptKind 单次凭据尝试的结论分类。
type attemptKind int

const (
	// attemptNet 网络/协议层失败：TCP 不通、超时、对端不是目标协议。
	// 不构成弱口令证据，也不代表目标服务「验证过我们」。
	attemptNet attemptKind = iota
	// attemptAuthFail 服务可达并给出了协议层应答，但拒绝了这组凭据
	//（或握手不兼容）。同样不构成弱口令证据，但证明目标可达。
	attemptAuthFail
	// attemptAuthed 凭据通过。这是唯一的弱口令证据。
	attemptAuthed
)

// credAttempt 一次尝试的结论与证据细节（细节不含口令明文）。
type credAttempt struct {
	Kind   attemptKind
	Detail string
}

// weakCredDefaultMaxAttempts 单目标认证尝试默认上限。任务自定义词表更大时
// 按「用户数×口令数」顺序截断——弱口令爆破的价值在前几百组，无限重试只会
// 打挂目标或触发封禁。
const weakCredDefaultMaxAttempts = 200

// credLoop 单目标凭据迭代：按 (用户 × 口令) 逐对尝试，命中即停，总次数封顶。
//
// stop 在每轮尝试前检查（通常返回 ctx.Done() != nil），返回 true 立即停止。
// try 必须自带超时与可取消（ctx 经闭包传入），并按 attemptKind 分类结论。
// 返回：命中的凭据（nil = 未命中）、已尝试对数、目标是否至少一次给出协议层
// 应答（reachable=true 表示「认证失败」，false 表示「纯网络失败」——二者
// 都是「没有弱口令证据」，但前者说明扫描通道本身工作正常）。
func credLoop(users, passwords []string, maxAttempts int, stop func() bool, try func(user, pass string) credAttempt) (*Credential, int, bool) {
	if maxAttempts <= 0 {
		maxAttempts = weakCredDefaultMaxAttempts
	}
	if len(users) == 0 {
		users = []string{""}
	}
	reachable := false
	attempts := 0
	for _, user := range users {
		for _, pass := range passwords {
			if stop != nil && stop() {
				return nil, attempts, reachable
			}
			if attempts >= maxAttempts {
				return nil, attempts, reachable
			}
			res := try(user, pass)
			attempts++
			if res.Kind == attemptAuthed {
				return &Credential{Username: user, Password: pass}, attempts, true
			}
			if res.Kind == attemptAuthFail {
				reachable = true
			}
		}
	}
	return nil, attempts, reachable
}

// nonEmpty 过滤空串（口令词表里的空行不参与爆破；Redis 的「无口令」尝试
// 由 BruteForceRedis 显式排在词表首位，不靠空串混进来）。
func nonEmpty(in []string) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

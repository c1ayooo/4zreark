package service

// 站点存活分级（文章「先降噪：存活分级」）：
//
//	app_not_ready（Rank 5）  端口开放、TCP 通，但 HTTP 未就绪（应用没起/非 HTTP/TLS 异常），
//	                        这类「半活」入口是最高价值攻击面，最容易被当成死资产忽略；
//	business（Rank 4）       收到正常业务响应（2xx/3xx/其他业务态）；
//	auth_blocked（Rank 3）   401/403/407 应用存活但被鉴权/访问控制挡住；
//	app_error（Rank 2）      5xx 应用存活但异常；
//	not_found（Rank 1）      404/410 收到响应但路径不存在；
//	unreachable（Rank 0）    DNS/TCP/TLS 均连不上；
//	unknown                  环境噪声（FakeIP/私网回落）无法判定。
//
// 存活分级与「失联判定」解耦：grade 只描述当前观测到的响应等级，不改变
// reachable/lost 语义（任何 HTTP 响应仍算 reachable）。

const (
	LivenessLevelBusiness    = "business"
	LivenessLevelAuthBlocked = "auth_blocked"
	LivenessLevelAppError    = "app_error"
	LivenessLevelNotFound    = "not_found"
	LivenessLevelAppNotReady = "app_not_ready"
	LivenessLevelUnreachable = "unreachable"
	LivenessLevelUnknown     = "unknown"
)

// LivenessGrade 是一次探测的存活分级结果。
type LivenessGrade struct {
	Level string `json:"level"`
	Label string `json:"label"`
	Rank  int    `json:"rank"`
}

// GradeLiveness 根据一次入口探测结果给出存活分级。
func GradeLiveness(res ProbeResult) LivenessGrade {
	if res.Outcome == ProbeReachable {
		switch {
		case res.StatusCode == 401 || res.StatusCode == 403 || res.StatusCode == 407:
			return LivenessGrade{Level: LivenessLevelAuthBlocked, Label: "应用存活但被鉴权/访问控制挡住", Rank: 3}
		case res.StatusCode >= 500:
			return LivenessGrade{Level: LivenessLevelAppError, Label: "应用存活但返回服务端错误", Rank: 2}
		case res.StatusCode == 404 || res.StatusCode == 410:
			return LivenessGrade{Level: LivenessLevelNotFound, Label: "应用存活但路径不存在", Rank: 1}
		default:
			return LivenessGrade{Level: LivenessLevelBusiness, Label: "应用正常响应业务内容", Rank: 4}
		}
	}
	if res.Outcome == ProbeInconclusive {
		return LivenessGrade{Level: LivenessLevelUnknown, Label: "环境噪声无法判定", Rank: 0}
	}
	// TCP 预连已成功、HTTP 阶段失败（非 2xx-5xx 响应）：端口开、应用未起/非 HTTP/TLS 异常。
	switch res.ReasonCode {
	case "http_error", "tls_fail", "http_timeout":
		return LivenessGrade{Level: LivenessLevelAppNotReady, Label: "端口开放但 HTTP 未就绪（应用未起/非HTTP/TLS异常）", Rank: 5}
	}
	return LivenessGrade{Level: LivenessLevelUnreachable, Label: "入口不可达", Rank: 0}
}

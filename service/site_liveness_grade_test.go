package service

import "testing"

func TestGradeLiveness(t *testing.T) {
	cases := []struct {
		name     string
		res      ProbeResult
		wantLvl  string
		wantRank int
	}{
		{name: "业务正常2xx", res: ProbeResult{Outcome: ProbeReachable, StatusCode: 200}, wantLvl: LivenessLevelBusiness, wantRank: 4},
		{name: "业务3xx", res: ProbeResult{Outcome: ProbeReachable, StatusCode: 302}, wantLvl: LivenessLevelBusiness, wantRank: 4},
		{name: "403应用鉴权", res: ProbeResult{Outcome: ProbeReachable, StatusCode: 403}, wantLvl: LivenessLevelAuthBlocked, wantRank: 3},
		{name: "401未授权", res: ProbeResult{Outcome: ProbeReachable, StatusCode: 401}, wantLvl: LivenessLevelAuthBlocked, wantRank: 3},
		{name: "5xx服务端错误", res: ProbeResult{Outcome: ProbeReachable, StatusCode: 502}, wantLvl: LivenessLevelAppError, wantRank: 2},
		{name: "404路径不存在", res: ProbeResult{Outcome: ProbeReachable, StatusCode: 404}, wantLvl: LivenessLevelNotFound, wantRank: 1},
		{name: "环境噪声不可判定", res: ProbeResult{Outcome: ProbeInconclusive, ReasonCode: "fakeip_fallback"}, wantLvl: LivenessLevelUnknown, wantRank: 0},
		{name: "端口通HTTP错应用未起", res: ProbeResult{Outcome: ProbeConnFail, ReasonCode: "http_error"}, wantLvl: LivenessLevelAppNotReady, wantRank: 5},
		{name: "端口通TLS异常", res: ProbeResult{Outcome: ProbeConnFail, ReasonCode: "tls_fail"}, wantLvl: LivenessLevelAppNotReady, wantRank: 5},
		{name: "端口通HTTP超时", res: ProbeResult{Outcome: ProbeConnFail, ReasonCode: "http_timeout"}, wantLvl: LivenessLevelAppNotReady, wantRank: 5},
		{name: "连接失败不可达", res: ProbeResult{Outcome: ProbeConnFail, ReasonCode: "conn_fail"}, wantLvl: LivenessLevelUnreachable, wantRank: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := GradeLiveness(tc.res)
			if got.Level != tc.wantLvl || got.Rank != tc.wantRank {
				t.Fatalf("got level=%q rank=%d label=%q, want level=%q rank=%d", got.Level, got.Rank, got.Label, tc.wantLvl, tc.wantRank)
			}
			if got.Label == "" {
				t.Fatalf("存活分级必须带可读说明")
			}
		})
	}
}

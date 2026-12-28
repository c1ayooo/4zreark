package fingerprint

import (
	"fmt"
	"strings"
	"testing"

	reconfp "github.com/c1ayooo/4zreark/internal/recon/fingerprint"
)

// 临时基准（不入库）：线性求值 vs gram 预筛，在不同正文体积下的单次耗时。
func BenchmarkTmpEval(b *testing.B) {
	rules := reconfp.DefaultRules()
	e := NewDSLEngine()
	e.LoadBuiltinRules()
	word := strings.Repeat("<div class=\"row item\">hello world 模板内容 </div>", 1)
	for _, kb := range []int{10, 100, 500} {
		body := ""
		for len(body) < kb*1024 {
			body += word
		}
		resp := &HTTPResponse{StatusCode: 200, Headers: map[string]string{"Server": "openresty", "Content-Type": "text/html; charset=utf-8"}, Body: body, Title: "t", URL: "https://a.example.com/"}
		obs := observationFromHTTP(resp)
		b.Run("linear/"+itoaKB(kb), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				reconfp.MatchObservation(rules, obs)
			}
		})
		b.Run("engine/"+itoaKB(kb), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				e.AnalyzeResponse(resp)
			}
		})
	}
}

func itoaKB(n int) string { return fmt.Sprintf("%dKB", n) }

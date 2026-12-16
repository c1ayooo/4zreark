package githubleak

import (
	"strings"
	"testing"
)

// llmTestEndpoints 内置词包端点子集（打分只做同现判断，直接给固定清单）。
var llmTestEndpoints = []string{"api.deepseek.com", "dashscope.aliyuncs.com"}

func TestScoreFindingKeywordTiers(t *testing.T) {
	cases := []struct {
		name    string
		keyword string
		frag    string
		want    int
		reason  string
	}{
		{"api_key 档位最高", "DEEPSEEK_API_KEY", "value here", scoreTierAPIKey, "上下文含 api_key 类变量名（+40）"},
		{"apikey 紧凑形态", "", "MOONSHOT_APIKEY=1", scoreTierAPIKey, "上下文含 api_key 类变量名（+40）"},
		{"api-key 连字符形态", "", "x-api-key: abc", scoreTierAPIKey, "上下文含 api_key 类变量名（+40）"},
		{"secret 档位", "SECRET", "", scoreTierSecret, "上下文含 secret（+30）"},
		{"token 档位", "AUTH_TOKEN", "", scoreTierToken, "上下文含 token（+20）"},
		{"key 档位", "access_key", "", scoreTierKey, "上下文含 key（+15）"},
		{"无档位", "dashscope", "plain text", 0, ""},
		{"key 词边界：monkey 不加分", "", "my monkey code", 0, ""},
		{"取最高档不叠加", "DEEPSEEK_API_KEY", "shared secret token", scoreTierAPIKey, "上下文含 api_key 类变量名（+40）"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			score, reasons := ScoreFinding("src/main.go", tc.frag, tc.keyword, nil)
			if score != tc.want {
				t.Fatalf("score = %d, want %d (reasons=%v)", score, tc.want, reasons)
			}
			if tc.reason == "" {
				if len(reasons) != 0 {
					t.Fatalf("reasons = %v, want 空", reasons)
				}
				return
			}
			if len(reasons) != 1 || reasons[0] != tc.reason {
				t.Fatalf("reasons = %v, want [%s]", reasons, tc.reason)
			}
		})
	}
}

func TestScoreFindingContextSignals(t *testing.T) {
	t.Run("敏感配置路径 +20", func(t *testing.T) {
		for _, p := range []string{
			".env", "config/.env.production", "config.yaml", "app/config.yml",
			"conf/app.json", "settings.py", "deploy/application.yml", "k8s/secret.toml",
			"docker-compose.yml", "src/main/resources/application.properties",
		} {
			score, reasons := ScoreFinding(p, "", "", nil)
			if score != scorePathConfig || len(reasons) != 1 {
				t.Fatalf("path %q score = %d reasons=%v, want +%d", p, score, reasons, scorePathConfig)
			}
		}
	})
	t.Run("配置目录段命中", func(t *testing.T) {
		for _, dir := range []string{"config/", "conf/", "deploy/", "k8s/"} {
			score, _ := ScoreFinding("app/"+dir+"values.yaml", "", "", nil)
			if score != scorePathConfig {
				t.Fatalf("dir %q score = %d, want +%d", dir, score, scorePathConfig)
			}
		}
	})
	t.Run("端点同现 +20 且多端点只加一次", func(t *testing.T) {
		score, reasons := ScoreFinding("src/main.go", "base = https://api.deepseek.com/v1", "", llmTestEndpoints)
		if score != scoreEndpoint || len(reasons) != 1 {
			t.Fatalf("score = %d reasons=%v, want +%d 单条", score, reasons, scoreEndpoint)
		}
		score, _ = ScoreFinding("src/main.go", "api.deepseek.com dashscope.aliyuncs.com", "", llmTestEndpoints)
		if score != scoreEndpoint {
			t.Fatalf("多端点同现 score = %d, want 只加一次 +%d", score, scoreEndpoint)
		}
	})
	t.Run("凭据前缀形态 +20", func(t *testing.T) {
		// 片段不带 key/secret/token 字样，单独验证形态加分。
		score, _ := ScoreFinding("src/main.go", `value = "sk-abcdefghij0123456789"`, "", nil)
		if score != scoreValueShape {
			t.Fatalf("sk- score = %d, want +%d", score, scoreValueShape)
		}
		score, _ = ScoreFinding("src/main.go", `id="ak-0123456789abcdef"`, "", nil)
		if score != scoreValueShape {
			t.Fatalf("ak- score = %d, want +%d", score, scoreValueShape)
		}
	})
	t.Run("长随机串 +20", func(t *testing.T) {
		score, _ := ScoreFinding("src/main.go", "value a1b2c3d4e5f6g7h8i9j0k1", "", nil)
		if score != scoreValueShape {
			t.Fatalf("长随机串 score = %d, want +%d", score, scoreValueShape)
		}
	})
	t.Run("task-/weak- 不触发前缀加分", func(t *testing.T) {
		score, _ := ScoreFinding("src/main.go", "it is a task-force list, quite weak-ish", "", nil)
		if score != 0 {
			t.Fatalf("误报前缀 score = %d, want 0", score)
		}
	})
}

func TestScoreFindingPenalties(t *testing.T) {
	// 纯降分夹逼在 0：断言理由出现 + 分数压到 0；组合场景（有加分对冲）再断言
	// 具体负值效果。
	assertReason := func(t *testing.T, reasons []string, want string) {
		t.Helper()
		for _, r := range reasons {
			if r == want {
				return
			}
		}
		t.Fatalf("reasons = %v, want 含 %q", reasons, want)
	}
	t.Run("文档/示例路径 −30", func(t *testing.T) {
		for _, p := range []string{"README.md", "docs/guide.rst", "examples/app.go", "sample.env.md"} {
			score, reasons := ScoreFinding(p, "", "", nil)
			if score != 0 {
				t.Fatalf("path %q score = %d, want 0（纯降分夹逼）", p, score)
			}
			assertReason(t, reasons, "路径疑似文档/示例（−30）")
		}
	})
	t.Run("测试/演示路径 −20", func(t *testing.T) {
		for _, p := range []string{"pkg/client_test.go", "internal/mock/store.go", "tests/fixtures/a.env", "demos/app.py"} {
			score, reasons := ScoreFinding(p, "", "", nil)
			if score != 0 {
				t.Fatalf("path %q score = %d, want 0（纯降分夹逼）", p, score)
			}
			assertReason(t, reasons, "路径疑似测试/演示（−20）")
		}
	})
	t.Run("构建/锁文件产物 −25", func(t *testing.T) {
		for _, p := range []string{"Cargo.lock", "dist/bundle.min.js", "assets/app.js.map", "yarn.lock"} {
			score, reasons := ScoreFinding(p, "", "", nil)
			if score != 0 {
				t.Fatalf("path %q score = %d, want 0（纯降分夹逼）", p, score)
			}
			assertReason(t, reasons, "路径疑似构建/锁文件产物（−25）")
		}
	})
	t.Run("降分能压掉关键词档位", func(t *testing.T) {
		// key 档位 +15 vs 文档 −30：组合后 0；secret 档位 +30 vs 测试 −20：10。
		if score, _ := ScoreFinding("docs/guide.md", "", "access_key", nil); score != 0 {
			t.Fatalf("key+docs score = %d, want 0", score)
		}
		if score, _ := ScoreFinding("internal/mock/store.go", "", "SECRET", nil); score != 10 {
			t.Fatalf("secret+test score = %d, want 10", score)
		}
	})
}

func TestScoreFindingPlaceholders(t *testing.T) {
	cases := []struct {
		name string
		frag string
	}{
		{"your_api_key 形态", `DEEPSEEK_API_KEY = "your_api_key_here"`},
		{"Your-Api-Key 大小写混排", `Your-Api-Key: <replace>`},
		{"xxx 占位", `api_key = xxx`},
		{"尖括号占位", `MOONSHOT_API_KEY=<your-key>`},
		{"模板变量 {{}}", `apiKey = {{ .Values.key }}`},
		{"模板变量 ${}", `DASHSCOPE_API_KEY=${DASHSCOPE_API_KEY}`},
		{"赋值空值", "DASHSCOPE_API_KEY=\nSILICONFLOW_API_KEY=sk-abc"},
		{"赋值引号空值", `DASHSCOPE_API_KEY=""`},
		{"值本身是示例词", `api_key = "example"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			score, reasons := ScoreFinding("src/main.go", tc.frag, "", nil)
			found := false
			for _, r := range reasons {
				if strings.Contains(r, "占位符") {
					found = true
				}
			}
			if !found {
				t.Fatalf("片段 %q 未给占位符理由: score=%d reasons=%v", tc.frag, score, reasons)
			}
			// 占位符 −45 强于任何单一加分档（40 封顶）：纯占位命中必被压到 0。
			if score > 40 {
				t.Fatalf("片段 %q score = %d，占位符降分未生效", tc.frag, score)
			}
		})
	}
}

func TestScoreFindingClampAndStack(t *testing.T) {
	t.Run("全加分夹到 100", func(t *testing.T) {
		// 40(api_key) + 20(.env) + 20(端点) + 20(sk-) = 100。
		score, _ := ScoreFinding(".env", `DEEPSEEK_API_KEY=sk-abcdefghij0123456789 https://api.deepseek.com`, "DEEPSEEK_API_KEY", llmTestEndpoints)
		if score != 100 {
			t.Fatalf("score = %d, want 100", score)
		}
	})
	t.Run("多降分夹到 0", func(t *testing.T) {
		// -30(docs) -20(test) -25(锁) -45(占位) = -120 → 0。
		score, _ := ScoreFinding("docs/examples/test/Cargo.lock", "api_key = xxx", "", nil)
		if score != 0 {
			t.Fatalf("score = %d, want 0", score)
		}
	})
	t.Run("真实 .env 命中落在高分区", func(t *testing.T) {
		// 模拟监控轮的真实输入：规则查询含 env 变量名 + .env 路径 + sk- 值。
		score, reasons := ScoreFinding(".env", "DEEPSEEK_API_KEY=sk-b1c2d3e4f5g6h7i8j9k0l1m2", `"DEEPSEEK_API_KEY" in:file`, llmTestEndpoints)
		if score < DefaultMinScore {
			t.Fatalf("score = %d, want ≥ %d；reasons=%v", score, DefaultMinScore, reasons)
		}
	})
	t.Run("纯端点文件落在低分区", func(t *testing.T) {
		score, _ := ScoreFinding("src/main.go", "const endpoint = 'https://dashscope.aliyuncs.com/api/v1'", `"dashscope" in:file`, llmTestEndpoints)
		if score >= DefaultMinScore {
			t.Fatalf("score = %d, want < %d（无密钥证据不应通知）", score, DefaultMinScore)
		}
	})
}

func TestScoreFindingEmTagsDoNotBreakTiers(t *testing.T) {
	// GitHub text-match 片段带 <em> 高亮：api_<em>key</em> 剥标记后必须命中档位。
	score, reasons := ScoreFinding("src/main.go", "DEEPSEEK_<em>API</em>_<em>KEY</em>=sk-abc", "", nil)
	if score < scoreTierAPIKey+scoreValueShape {
		t.Fatalf("score = %d, want ≥ %d；reasons=%v", score, scoreTierAPIKey+scoreValueShape, reasons)
	}
}

func TestJoinScoreFragments(t *testing.T) {
	joined := JoinScoreFragments([]string{"a", "b"})
	if joined != "a\nb" {
		t.Fatalf("joined = %q", joined)
	}
	big := JoinScoreFragments([]string{strings.Repeat("x", maxScoreFragmentBytes+100)})
	if len(big) != maxScoreFragmentBytes {
		t.Fatalf("超长片段未截断: %d", len(big))
	}
	if got := JoinScoreFragments(nil); got != "" {
		t.Fatalf("nil fragments = %q", got)
	}
}

func TestSanitizeScoreReasons(t *testing.T) {
	reasons := make([]string, 0, maxScoreReasons+5)
	for i := 0; i < maxScoreReasons+5; i++ {
		reasons = append(reasons, strings.Repeat("理", 60)+strings.Repeat("x", 120))
	}
	got := sanitizeScoreReasons(reasons)
	if len(got) != maxScoreReasons {
		t.Fatalf("理由条数 = %d, want %d", len(got), maxScoreReasons)
	}
	for _, r := range got {
		if len([]rune(r)) > 100 {
			t.Fatalf("理由未按 rune 截断: %d runes", len([]rune(r)))
		}
	}
	if got := sanitizeScoreReasons([]string{"  ", "\x07bad", "ok"}); len(got) != 1 || got[0] != "ok" {
		t.Fatalf("空串/控制字符理由未清洗: %v", got)
	}
	if sanitizeScoreReasons(nil) != nil {
		t.Fatal("nil 理由应返回 nil")
	}
}

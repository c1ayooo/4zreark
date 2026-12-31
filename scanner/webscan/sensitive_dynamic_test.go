package webscan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func sensitiveTestScanner(srv *httptest.Server) *ContentScanner {
	return &ContentScanner{HTTPClient: srv.Client()}
}

func TestSensitiveBodyExcerptTruncation(t *testing.T) {
	if excerpt, truncated := sensitiveBodyExcerpt("hello"); excerpt != "hello" || truncated {
		t.Fatalf("短内容不应截断: excerpt=%q truncated=%v", excerpt, truncated)
	}

	exact := strings.Repeat("a", SensitiveBodyStoreLimit)
	if excerpt, truncated := sensitiveBodyExcerpt(exact); truncated || len(excerpt) != SensitiveBodyStoreLimit {
		t.Fatalf("恰好达到上限不应标记截断: truncated=%v len=%d", truncated, len(excerpt))
	}

	over := exact + "0123456789"
	excerpt, truncated := sensitiveBodyExcerpt(over)
	if !truncated || len(excerpt) != SensitiveBodyStoreLimit {
		t.Fatalf("超限内容应截断到 %d 字节: truncated=%v len=%d", SensitiveBodyStoreLimit, truncated, len(excerpt))
	}

	// 多字节字符被上限切断时必须回退到字符边界，结果仍是合法 UTF-8。
	multi := strings.Repeat("秘", SensitiveBodyStoreLimit/3+10)
	excerpt, truncated = sensitiveBodyExcerpt(multi)
	if !truncated || len(excerpt) > SensitiveBodyStoreLimit || !utf8.ValidString(excerpt) {
		t.Fatalf("多字节内容截断结果不合法: truncated=%v len=%d valid=%v", truncated, len(excerpt), utf8.ValidString(excerpt))
	}

	// 非法 UTF-8 字节替换为 '?'，不把坏字节落库（连续坏字节折叠为一个 '?'）。
	bad := strings.Repeat("\xff", SensitiveBodyStoreLimit+10)
	excerpt, truncated = sensitiveBodyExcerpt(bad)
	if !truncated || len(excerpt) > SensitiveBodyStoreLimit || !utf8.ValidString(excerpt) || excerpt != "?" {
		t.Fatalf("非法 UTF-8 应被替换: truncated=%v len=%d valid=%v", truncated, len(excerpt), utf8.ValidString(excerpt))
	}
}

func TestTruncateSensitiveUTF8Boundaries(t *testing.T) {
	if got := truncateSensitiveUTF8("abc", 0); got != "" {
		t.Fatalf("maxBytes<=0 应返回空串: %q", got)
	}
	if got := truncateSensitiveUTF8("abc", 2); got != "ab" {
		t.Fatalf("ASCII 截断错误: %q", got)
	}
	// "密钥" 每个字符 3 字节：上限 4 字节时只能保留第一个字符。
	if got := truncateSensitiveUTF8("密钥", 4); got != "密" || !utf8.ValidString(got) {
		t.Fatalf("多字节字符不应被切断: %q", got)
	}
}

func TestSensitiveContextSnippet(t *testing.T) {
	body := "name=alice   password=\"hunter2secret\" \n\n next line"
	start := strings.Index(body, "hunter2secret")
	if start < 0 {
		t.Fatal("测试数据缺少命中词")
	}
	got := sensitiveContextSnippet(body, start, start+len("hunter2secret"))
	if !strings.Contains(got, "hunter2secret") {
		t.Fatalf("上下文应包含命中词: %q", got)
	}
	if strings.Contains(got, "\n") || strings.Contains(got, "  ") {
		t.Fatalf("上下文应压缩空白: %q", got)
	}
	if len(got) > SensitiveContextMaxBytes || !utf8.ValidString(got) {
		t.Fatalf("上下文超出长度限制或非法 UTF-8: len=%d", len(got))
	}
	if !strings.Contains(got, `name=alice password="hunter2secret"`) {
		t.Fatalf("上下文应保留命中词前文: %q", got)
	}

	// 越界与空内容不应 panic。
	if got := sensitiveContextSnippet("", 0, 0); got != "" {
		t.Fatalf("空内容应返回空上下文: %q", got)
	}
	if got := sensitiveContextSnippet("abc", -5, 3); got != "abc" {
		t.Fatalf("负起点应对齐为 0: %q", got)
	}
	if got := sensitiveContextSnippet("abc", 10, 20); got != "abc" {
		t.Fatalf("起点越界应对齐到内容末尾并返回全文: %q", got)
	}
	if got := sensitiveContextSnippet("", 3, 10); got != "" {
		t.Fatalf("空内容的越界起点应返回空串: %q", got)
	}
	if got := sensitiveContextSnippet("abc", 2, 1); got != "abc" {
		t.Fatalf("end<start 应按 start 处理: %q", got)
	}

	// 多字节字符：命中位置在长中文串中部，两侧截取不得切断字符。
	multi := strings.Repeat("密钥", 300)
	hitStart := 150 * len("密")
	snippet := sensitiveContextSnippet(multi, hitStart, hitStart+len("密钥"))
	if !utf8.ValidString(snippet) || len(snippet) > SensitiveContextMaxBytes || !strings.Contains(snippet, "密钥") {
		t.Fatalf("多字节上下文不合法: valid=%v len=%d snippet=%q", utf8.ValidString(snippet), len(snippet), snippet)
	}
}

func TestSetDynamicSensitivePatternsValidation(t *testing.T) {
	ClearDynamicSensitivePatterns()
	defer ClearDynamicSensitivePatterns()

	baseline := len(getSensitivePatterns())
	if baseline == 0 {
		t.Fatal("内置敏感规则不应为空")
	}

	cases := []struct {
		name     string
		patterns []DynamicSensitivePattern
	}{
		{name: "nil 切片", patterns: nil},
		{name: "空名称", patterns: []DynamicSensitivePattern{{Name: "   ", Pattern: `abc`}}},
		{name: "重名", patterns: []DynamicSensitivePattern{{Name: "dup", Pattern: `abc`}, {Name: " dup ", Pattern: `xyz`}}},
		{name: "非法正则", patterns: []DynamicSensitivePattern{{Name: "bad", Pattern: `(`}}},
		{name: "部分成功整体失败", patterns: []DynamicSensitivePattern{{Name: "ok", Pattern: `ok_\d+`}, {Name: "bad", Pattern: `[a-`}}},
	}
	for _, tc := range cases {
		n, err := SetDynamicSensitivePatterns(tc.patterns)
		if err == nil {
			t.Fatalf("%s: 期望报错", tc.name)
		}
		if n != 0 {
			t.Fatalf("%s: 失败时不应返回生效数量, got=%d", tc.name, n)
		}
		if got := ActiveSensitivePatternCount(); got != baseline {
			t.Fatalf("%s: 校验失败后规则集应保持不变, got=%d want=%d", tc.name, got, baseline)
		}
	}
}

func TestDynamicSensitivePatternsDriveScan(t *testing.T) {
	ClearDynamicSensitivePatterns()
	defer ClearDynamicSensitivePatterns()

	const awsKey = "AKIAABCDEFGHIJKLMNOP"
	body := "line1\nline2\nAWS=" + awsKey + "\ncustom corp_AbCdEf1234567890 end\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	scanner := sensitiveTestScanner(srv)

	findByPattern := func(res *SensitiveResult, pattern string) *SensitiveFinding {
		for i := range res.Findings {
			if res.Findings[i].Pattern == pattern {
				return &res.Findings[i]
			}
		}
		return nil
	}

	// 1) 未加载动态规则：走内置规则（getDefaultSensitivePatterns 中的 aws_access_key），
	// 并附带命中上下文/行号/响应体快照。
	base := scanner.ScanSensitiveInfo(context.Background(), srv.URL)
	aws := findByPattern(base, "aws_access_key")
	if aws == nil {
		t.Fatalf("内置规则应命中 AWS Access Key, findings=%+v", base.Findings)
	}
	if aws.Line != 3 || !strings.Contains(aws.Context, "AWS="+awsKey) {
		t.Fatalf("内置规则命中上下文/行号不正确: line=%d context=%q", aws.Line, aws.Context)
	}
	if aws.Location != "body" || aws.Type != "credential" || aws.Severity != "high" {
		t.Fatalf("内置规则元数据丢失: %+v", aws)
	}
	if base.BodyExcerpt != body || base.BodySize != len(body) || base.BodyTruncated {
		t.Fatalf("短响应体快照应完整保留: size=%d excerptLen=%d truncated=%v", base.BodySize, len(base.BodyExcerpt), base.BodyTruncated)
	}
	if findByPattern(base, "op_corp_token") != nil {
		t.Fatal("动态规则尚未加载时不应命中 op_corp_token")
	}

	// 2) 加载动态规则：整体替换内置规则。
	n, err := SetDynamicSensitivePatterns([]DynamicSensitivePattern{
		{Name: "op_corp_token", Pattern: `corp_[A-Za-z0-9]{12,}`, Type: "custom_token", Severity: "high"},
	})
	if err != nil || n != 1 {
		t.Fatalf("加载动态规则失败: n=%d err=%v", n, err)
	}
	if got := ActiveSensitivePatternCount(); got != 1 {
		t.Fatalf("动态规则生效数量错误: got=%d", got)
	}
	dyn := scanner.ScanSensitiveInfo(context.Background(), srv.URL)
	corp := findByPattern(dyn, "op_corp_token")
	if corp == nil {
		t.Fatalf("动态规则应命中 corp token, findings=%+v", dyn.Findings)
	}
	if len(corp.Matches) != 1 || corp.Matches[0] != "corp_AbCdEf1234567890" {
		t.Fatalf("动态规则命中原文不正确: %+v", corp.Matches)
	}
	if corp.Type != "custom_token" || corp.Severity != "high" || corp.Confidence != 70 {
		t.Fatalf("动态规则元数据不正确: %+v", corp)
	}
	if corp.Line != 4 || !strings.Contains(corp.Context, "corp_AbCdEf1234567890") || strings.Contains(corp.Context, "\n") {
		t.Fatalf("动态规则上下文/行号不正确: line=%d context=%q", corp.Line, corp.Context)
	}
	if findByPattern(dyn, "aws_access_key") != nil {
		t.Fatal("动态规则加载后不应再命中内置规则（停用/替换应即时生效）")
	}

	// 3) 非法动态规则不破坏当前生效规则集。
	if _, err := SetDynamicSensitivePatterns([]DynamicSensitivePattern{{Name: "bad", Pattern: `(`}}); err == nil {
		t.Fatal("非法正则应报错")
	}
	if got := ActiveSensitivePatternCount(); got != 1 {
		t.Fatalf("非法更新后原动态规则集应保持不变: got=%d", got)
	}

	// 4) 空规则集：停止敏感匹配且不附带响应体快照。
	if n, err := SetDynamicSensitivePatterns([]DynamicSensitivePattern{}); err != nil || n != 0 {
		t.Fatalf("安装空规则集失败: n=%d err=%v", n, err)
	}
	empty := scanner.ScanSensitiveInfo(context.Background(), srv.URL)
	if empty.Found != 0 || len(empty.Findings) != 0 || empty.BodyExcerpt != "" || empty.BodyTruncated {
		t.Fatalf("空规则集不应产生敏感命中或保留快照: %+v", empty)
	}

	// 5) Clear 回退内置规则集。
	ClearDynamicSensitivePatterns()
	if got, want := ActiveSensitivePatternCount(), len(getSensitivePatterns()); got != want {
		t.Fatalf("Clear 后应回退内置规则数量: got=%d want=%d", got, want)
	}
	restored := scanner.ScanSensitiveInfo(context.Background(), srv.URL)
	if findByPattern(restored, "aws_access_key") == nil {
		t.Fatal("Clear 后内置规则应恢复命中")
	}
}

func TestDynamicSensitivePatternsTruncateLargeBody(t *testing.T) {
	ClearDynamicSensitivePatterns()
	defer ClearDynamicSensitivePatterns()

	body := "huge_123456 " + strings.Repeat("y", SensitiveBodyStoreLimit+4096)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	if _, err := SetDynamicSensitivePatterns([]DynamicSensitivePattern{{Name: "op_huge", Pattern: `huge_[0-9]+`}}); err != nil {
		t.Fatalf("加载动态规则失败: %v", err)
	}
	res := sensitiveTestScanner(srv).ScanSensitiveInfo(context.Background(), srv.URL)
	if len(res.Findings) != 1 || res.Findings[0].Pattern != "op_huge" {
		t.Fatalf("应只命中 op_huge: %+v", res.Findings)
	}
	if res.Findings[0].Matches[0] != "huge_123456" || !strings.Contains(res.Findings[0].Context, "huge_123456") {
		t.Fatalf("大响应体命中信息不正确: %+v", res.Findings[0])
	}
	if !res.BodyTruncated || len(res.BodyExcerpt) != SensitiveBodyStoreLimit || res.BodySize != len(body) {
		t.Fatalf("大响应体应截断到 %d 字节并记录原始大小: excerptLen=%d size=%d truncated=%v",
			SensitiveBodyStoreLimit, len(res.BodyExcerpt), res.BodySize, res.BodyTruncated)
	}
	if !strings.HasPrefix(body, res.BodyExcerpt) || !utf8.ValidString(res.BodyExcerpt) {
		t.Fatal("截断的快照应是原文前缀且为合法 UTF-8")
	}
}

func TestDynamicSensitivePatternsConcurrentAccess(t *testing.T) {
	ClearDynamicSensitivePatterns()
	defer ClearDynamicSensitivePatterns()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				switch (id + i) % 4 {
				case 0:
					_, _ = SetDynamicSensitivePatterns([]DynamicSensitivePattern{
						{Name: fmt.Sprintf("op_%d_%d", id, i), Pattern: fmt.Sprintf(`tok%d_%d_[a-z]+`, id, i), Severity: "medium"},
					})
				case 1:
					if _, err := SetDynamicSensitivePatterns([]DynamicSensitivePattern{{Name: "bad", Pattern: `(`}}); err == nil {
						t.Errorf("非法正则应报错")
					}
				case 2:
					_ = ActiveSensitivePatternCount()
				case 3:
					if i%10 == 0 {
						ClearDynamicSensitivePatterns()
					}
					_ = len(activeSensitivePatterns())
				}
			}
		}(g)
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("并发访问动态规则超时")
	}
}

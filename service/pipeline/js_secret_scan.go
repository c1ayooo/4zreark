package pipeline

// JS 密钥检测后端：复用 GitHub 泄露监控（internal/githubleak）的规则集与
// 脱敏语义，替代已随 nuclei 运行时移除的 file 协议 keys 模板。选它而不是
// webrecon.CollectLeaks 的原因：检测器自带置信度分级、占位值闸、AK/Secret
// 配对闸与 HMAC 指纹，Detect 只回脱敏证据——与凭据纪律一致（AGENTS 硬规则 6：
// 凭据不落盘、不回显），而旧 nuclei 路径的 ExtractResults 是明文入库。
//
// 明文只存活在检测器内部：Candidate.SecretValue 一律不读不传不落库，
// 命中只保留类型 / 变量名 / 行号 / 指纹前缀。

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/githubleak"
)

// jsSecretChunkBytes 单分片目标体积。检测器对超 64KB 的片段整体跳过，
// JS bundle 动辄数 MB，必须切片；留 4KB 余量防边界字节超限。
const jsSecretChunkBytes = 60 << 10

// jsSecretChunkOverlapLines 相邻分片的重叠行数。分片按行对齐后仍可能把
// 多行密钥块（4096 位 RSA 私钥约 51 行）切在边界两侧，重叠覆盖之；
// 重复命中靠指纹去重兜底。
const jsSecretChunkOverlapLines = 64

// jsSecretHit 一条脱敏后的 JS 密钥发现（不含明文）。
type jsSecretHit struct {
	Kind        string // 规则标识（aws_access_key_id / aliyun_access_key …）
	Key         string // 赋值类命中的变量名；强特征命中（自带特征前缀的 token）为空
	Confidence  string // likely / suspected
	Severity    string // critical / high / medium
	Fingerprint string // HMAC 指纹，同值同指纹，跨分片去重
	Line        int    // 命中所在分片的起始行（近似定位）
}

// jsSecretAnalyzer githubleak 检测器的 JS 侧适配。
type jsSecretAnalyzer struct {
	detector *githubleak.Detector
}

// newJSSecretAnalyzer 用部署的 JWT 签名密钥派生 HMAC 指纹密钥（域分离，
// 不与 JWT 签名复用同一明文）。签名密钥缺失（未加载配置 / worker 未配置
// 密钥）时 detector 为 nil，调用方降级透传——指纹密钥不落配置文件，
// 随部署密钥走。JWTSecretOrNil 是 nil 容错访问器，构造路径禁止 FailFast。
func newJSSecretAnalyzer() *jsSecretAnalyzer {
	return newJSSecretAnalyzerWithKey(config.JWTSecretOrNil())
}

// newJSSecretAnalyzerWithKey 测试与显式密钥注入入口。
func newJSSecretAnalyzerWithKey(secret string) *jsSecretAnalyzer {
	a := &jsSecretAnalyzer{}
	if strings.TrimSpace(secret) == "" {
		return a
	}
	digest := sha256.Sum256([]byte("4zreark/jsaudit/fingerprint/v1\x00" + secret))
	detector, err := githubleak.NewDetector(githubleak.Settings{
		FingerprintKey: "hex:" + hex.EncodeToString(digest[:]),
	})
	if err != nil {
		return a
	}
	a.detector = detector
	return a
}

// Analyze 检测单个 JS 产物（或 source map 还原的源文件），返回脱敏命中；
// 同一指纹只出一条。srcURL 仅用于证据定位，不参与判定。
func (a *jsSecretAnalyzer) Analyze(srcURL string, content []byte) []jsSecretHit {
	if a == nil || a.detector == nil || len(content) == 0 {
		return nil
	}
	var hits []jsSecretHit
	seen := map[string]struct{}{}
	for _, chunk := range jsSecretChunks(content, jsSecretChunkBytes) {
		// 行号经 HTMLURL 片段传入（检测器按 #L<n> 解析），整片共用起始行。
		item := githubleak.SearchItem{
			Repository: "js-audit",
			Path:       srcURL,
			HTMLURL:    fmt.Sprintf("%s#L%d", srcURL, chunk.line),
			Fragments:  []string{chunk.text},
		}
		// Candidate.SecretValue 是明文，按凭据纪律不读——只用脱敏字段。
		for _, c := range a.detector.Detect("", item) {
			dedup := c.SecretType + ":" + c.Fingerprint
			if _, ok := seen[dedup]; ok {
				continue
			}
			seen[dedup] = struct{}{}
			hits = append(hits, jsSecretHit{
				Kind:        c.SecretType,
				Key:         c.SecretKey,
				Confidence:  c.Confidence,
				Severity:    c.Severity,
				Fingerprint: c.Fingerprint,
				Line:        c.Line,
			})
		}
	}
	return hits
}

// jsSecretChunk 一个检测分片：文本 + 起始行（1-based）。
type jsSecretChunk struct {
	text string
	line int
}

// jsSecretChunks 按行累积切分，单片 ≤ max 字节。超长单行（压缩 JS 整文件
// 一行很常见）硬切并回退到最近的 UTF-8 边界——检测器对非法 UTF-8 片段
// 整体跳过，边界字节必须合法。
func jsSecretChunks(content []byte, max int) []jsSecretChunk {
	if len(content) == 0 {
		return nil
	}
	lines := strings.Split(string(content), "\n")
	out := make([]jsSecretChunk, 0, 1+len(content)/max)

	i := 0
	for i < len(lines) {
		start := i
		cur := &strings.Builder{}
		curBytes := 0
		for i < len(lines) && curBytes+len(lines[i])+1 <= max {
			cur.WriteString(lines[i])
			cur.WriteByte('\n')
			curBytes += len(lines[i]) + 1
			i++
		}
		if i == start {
			// 单行超限：硬切并回退 UTF-8 边界；行号统一记该行（近似）。
			// 边界回退只在中途切点（segEnd < len）时进行——切点是行尾时
			// 无需调整，直接取该字节为界会索引越界。
			ln := lines[i]
			for segStart := 0; segStart < len(ln); {
				segEnd := min(segStart+max, len(ln))
				for segEnd < len(ln) && segEnd > segStart+1 && !utf8.RuneStart(ln[segEnd]) {
					segEnd--
				}
				out = append(out, jsSecretChunk{text: ln[segStart:segEnd], line: i + 1})
				segStart = segEnd
			}
			i++
			continue
		}
		out = append(out, jsSecretChunk{text: cur.String(), line: start + 1})
		// 回退 overlap 行重扫，覆盖被边界切开的多行密钥块。
		// 至少前进一行（i-start==1 时不回退），保证循环终止。
		i -= min(jsSecretChunkOverlapLines, i-start-1)
	}
	return out
}

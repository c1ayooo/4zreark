package service

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/c1ayooo/4zreark/config"
	"github.com/c1ayooo/4zreark/internal/llm"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
)

// 仓级审计的工具循环（契约 sentinel-audit.md §4）。
//
// 审计 agent（计划/Sink/链路/质疑者）跑在 eino adk ChatModelAgent 的 ReAct 循环里
// （与对话模块同一既有依赖，不新增队列），工具全部只读、绑定会话的 (mirror, sha)：
//   - list_tree     递归文件列表（blob，带大小）
//   - read_file     按行读文件（行号前缀，模型引用证据时直接抄行号）
//   - grep          字面量检索（git grep --fixed-strings，无正则语义）
//   - changed_files 增量审计的变更文件面（full 模式返回说明）
//
// 安全约束：所有工具走 SentinelSource 的 mirror 管道（revision 十六进制校验、
// path 拒绝绝对路径与 ..、输出截断），与 ReadCommitFile 同一条防线。

// llmChatModel 是审计 agent 用的聊天模型别名（与对话模块同一 eino model 包）。
type llmChatModel = model.BaseChatModel

// newAuditChatModel 构造审计用的聊天模型。密钥缺失返回配置错误（创建会话时已前置
// 检查，这里兜底防运行期密钥被撤销）。
func newAuditChatModel(ctx context.Context, cfg config.LLMConfig) (llmChatModel, error) {
	if cfg.EffectiveAPIKey() == "" {
		return nil, fmt.Errorf("%w: 模型密钥未配置", errSentinelConfig)
	}
	cm, err := llm.NewChatModel(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return cm, nil
}

// auditTool 是一个绑定了会话上下文的只读工具（tool.BaseTool 最小实现）。
type auditTool struct {
	info *schema.ToolInfo
	fn   func(ctx context.Context, argsJSON string) (string, error)
}

func (t *auditTool) Info(_ context.Context) (*schema.ToolInfo, error) { return t.info, nil }

func (t *auditTool) InvokableRun(ctx context.Context, argumentsInJSON string, _ ...tool.Option) (string, error) {
	return t.fn(ctx, argumentsInJSON)
}

// auditToolEnv 是工具共享的会话上下文。
type auditToolEnv struct {
	source *SentinelSource
	repoID string
	sha    string
	// changedFiles 是增量审计的变更面；full 模式为 nil。
	changedFiles []string
}

// buildAuditTools 构造审计 agent 的工具集。
func buildAuditTools(env *auditToolEnv) []tool.BaseTool {
	return []tool.BaseTool{
		newAuditListTreeTool(env),
		newAuditReadFileTool(env),
		newAuditGrepTool(env),
		newAuditChangedFilesTool(env),
	}
}

// auditParseArgs 解析工具入参；解析失败返回错误文本供模型自纠。
func auditParseArgs(argsJSON string, out any) error {
	if strings.TrimSpace(argsJSON) == "" {
		return nil
	}
	if err := json.Unmarshal([]byte(argsJSON), out); err != nil {
		return fmt.Errorf("参数必须是合法 JSON 对象: %v", err)
	}
	return nil
}

func newAuditListTreeTool(env *auditToolEnv) *auditTool {
	return &auditTool{
		info: &schema.ToolInfo{
			Name: "list_tree",
			Desc: "递归列出目标提交下的文件（相对路径与字节数）。先浏览结构再决定读哪些文件。",
			ParamsOneOf: schema.NewParamsOneOfByParams(map[string]*schema.ParameterInfo{
				"path": {Desc: "可选路径前缀过滤，如 cmd/ 或 internal/server", Type: schema.String},
			}),
		},
		fn: func(ctx context.Context, argsJSON string) (string, error) {
			var p struct {
				Path string `json:"path"`
			}
			if err := auditParseArgs(argsJSON, &p); err != nil {
				return err.Error(), nil
			}
			entries, truncated, err := env.source.ListTree(ctx, env.repoID, env.sha, strings.TrimSpace(p.Path), 800)
			if err != nil {
				return "", err
			}
			lines := make([]string, 0, len(entries)+1)
			for _, e := range entries {
				lines = append(lines, fmt.Sprintf("%d\t%s", e.Size, e.Path))
			}
			if truncated {
				lines = append(lines, "…（超出 800 条，请用 path 前缀缩小范围）")
			}
			return strings.Join(lines, "\n"), nil
		},
	}
}

// auditReadFileMaxLines 是单次读文件的行数上限（防一个调用吃掉大半预算）。
const auditReadFileMaxLines = 400

func newAuditReadFileTool(env *auditToolEnv) *auditTool {
	return &auditTool{
		info: &schema.ToolInfo{
			Name: "read_file",
			Desc: "按行读取目标提交里的一个文件，每行带行号前缀（引用证据时必须抄这里的行号）。",
			ParamsOneOf: schema.NewParamsOneOfByParams(map[string]*schema.ParameterInfo{
				"path":       {Desc: "仓库根相对路径", Required: true, Type: schema.String},
				"start_line": {Desc: "起始行（1 起，默认 1）", Type: schema.Integer},
				"end_line":   {Desc: "结束行（含），单次最多 400 行", Type: schema.Integer},
			}),
		},
		fn: func(ctx context.Context, argsJSON string) (string, error) {
			var p struct {
				Path      string `json:"path"`
				StartLine int    `json:"start_line"`
				EndLine   int    `json:"end_line"`
			}
			if err := auditParseArgs(argsJSON, &p); err != nil {
				return err.Error(), nil
			}
			content, err := env.source.ReadCommitFile(ctx, env.repoID, env.sha, strings.TrimSpace(p.Path), sentinelBlobLimit)
			if err != nil {
				return "", err
			}
			lines := strings.Split(content, "\n")
			start := p.StartLine
			if start < 1 {
				start = 1
			}
			end := p.EndLine
			if end < start {
				end = start + auditReadFileMaxLines - 1
			}
			if end-start+1 > auditReadFileMaxLines {
				end = start + auditReadFileMaxLines - 1
			}
			if start > len(lines) {
				return "（起始行超出文件行数）", nil
			}
			if end > len(lines) {
				end = len(lines)
			}
			var b strings.Builder
			for i := start; i <= end; i++ {
				fmt.Fprintf(&b, "%d→%s\n", i, strings.TrimSuffix(lines[i-1], "\r"))
			}
			if end < len(lines) {
				fmt.Fprintf(&b, "…（共 %d 行，可继续用 start_line=%d 读取）\n", len(lines), end+1)
			}
			return b.String(), nil
		},
	}
}

func newAuditGrepTool(env *auditToolEnv) *auditTool {
	return &auditTool{
		info: &schema.ToolInfo{
			Name: "grep",
			Desc: "在目标提交的代码树里做字面量检索（非正则），返回 path:line:text。",
			ParamsOneOf: schema.NewParamsOneOfByParams(map[string]*schema.ParameterInfo{
				"pattern": {Desc: "要检索的原始字符串", Required: true, Type: schema.String},
				"path":    {Desc: "可选路径前缀过滤", Type: schema.String},
			}),
		},
		fn: func(ctx context.Context, argsJSON string) (string, error) {
			var p struct {
				Pattern string `json:"pattern"`
				Path    string `json:"path"`
			}
			if err := auditParseArgs(argsJSON, &p); err != nil {
				return err.Error(), nil
			}
			hits, err := env.source.GrepAt(ctx, env.repoID, env.sha, p.Pattern, strings.TrimSpace(p.Path), 120)
			if err != nil {
				return "", err
			}
			if len(hits) == 0 {
				return "（无命中）", nil
			}
			lines := make([]string, 0, len(hits))
			for _, h := range hits {
				lines = append(lines, fmt.Sprintf("%s:%d:%s", h.Path, h.Line, h.Text))
			}
			return strings.Join(lines, "\n"), nil
		},
	}
}

func newAuditChangedFilesTool(env *auditToolEnv) *auditTool {
	return &auditTool{
		info: &schema.ToolInfo{
			Name:        "changed_files",
			Desc:        "列出本次审计范围内的变更文件（增量审计的受影响面；全量审计返回说明）。",
			ParamsOneOf: schema.NewParamsOneOfByParams(map[string]*schema.ParameterInfo{}),
		},
		fn: func(_ context.Context, _ string) (string, error) {
			if len(env.changedFiles) == 0 {
				return "（全量审计：无变更面限制，整个提交树都在范围内）", nil
			}
			return strings.Join(env.changedFiles, "\n"), nil
		},
	}
}

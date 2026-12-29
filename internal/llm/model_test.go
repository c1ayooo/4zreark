package llm

import (
	"context"
	"testing"

	"github.com/c1ayooo/4zreark/config"
	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
)

type captureOptionsModel struct{ generateOptions int }

func (m *captureOptionsModel) Generate(_ context.Context, _ []*schema.Message, opts ...model.Option) (*schema.Message, error) {
	m.generateOptions = len(opts)
	return schema.AssistantMessage("ok", nil), nil
}

func (m *captureOptionsModel) Stream(_ context.Context, _ []*schema.Message, opts ...model.Option) (*schema.StreamReader[*schema.Message], error) {
	m.generateOptions = len(opts)
	return schema.StreamReaderFromArray([]*schema.Message{schema.AssistantMessage("ok", nil)}), nil
}

func TestExtraHeaderModelInjectsHeaders(t *testing.T) {
	base := &captureOptionsModel{}
	wrapped := &extraHeaderModel{base: base, headers: map[string]string{"x-opencode-session": "4zreark"}}
	if _, err := wrapped.Generate(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if base.generateOptions != 1 {
		t.Fatalf("Generate 收到 %d 个额外 option，期望 1", base.generateOptions)
	}
	if _, err := wrapped.Stream(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if base.generateOptions != 1 {
		t.Fatalf("Stream 收到 %d 个额外 option，期望 1", base.generateOptions)
	}
}

func TestNewChatModelOpenCodeGoSession(t *testing.T) {
	cm, err := newChatModel(context.Background(), config.LLMConfig{
		BaseURL: "https://opencode.ai/inference/go/openai/v1",
		APIKey:  "test-key", Model: "deepseek-v4.1-flash",
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	var wrapped *extraHeaderModel
	switch v := cm.(type) {
	case *extraHeaderModel:
		wrapped = v
	case *retryModel:
		wrapped, _ = v.base.(*extraHeaderModel)
	}
	if wrapped == nil {
		t.Fatalf("OpenCode Go 应自动包请求头，实际 %T", cm)
	}
	if got := wrapped.headers["x-opencode-session"]; got != "4zreark" {
		t.Fatalf("x-opencode-session = %q，期望 4zreark", got)
	}
}

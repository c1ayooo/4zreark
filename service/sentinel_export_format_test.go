package service

import (
	"errors"
	"testing"
)

// 发现报告导出的格式归一化（normalizeExportFormat）：不传按 md；md / pdf 大小写不敏感；
// 其余报 ErrUnsupportedExportFormat（接口层据此回 400 而不是 500）。
func TestNormalizeExportFormat(t *testing.T) {
	for raw, want := range map[string]string{"": "md", "  ": "md", "md": "md", "PDF": "pdf", " pdf ": "pdf"} {
		got, err := normalizeExportFormat(raw)
		if err != nil || got != want {
			t.Errorf("normalizeExportFormat(%q) = %q, %v; want %q, nil", raw, got, err, want)
		}
	}
	for _, raw := range []string{"xlsx", "docx", "html"} {
		_, err := normalizeExportFormat(raw)
		if !errors.Is(err, ErrUnsupportedExportFormat) {
			t.Errorf("normalizeExportFormat(%q) 应报 ErrUnsupportedExportFormat，得到 %v", raw, err)
		}
	}
}

package pipeline

import (
	"testing"

	reconportscan "github.com/c1ayooo/4zreark/internal/recon/portscan"
)

func TestFallbackPortsByMode(t *testing.T) {
	m := &PortScanModule{}
	if got := m.fallbackPorts(); len(got) != len(reconportscan.Top100) {
		t.Fatalf("default fallback len = %d, want %d", len(got), len(reconportscan.Top100))
	}
	m.scanMode = "top1000"
	got1000 := m.fallbackPorts()
	if len(got1000) != 1000 {
		t.Fatalf("top1000 fallback len = %d, want 1000", len(got1000))
	}
	m.scanMode = "top2000"
	got2000 := m.fallbackPorts()
	if len(got2000) != 2000 {
		t.Fatalf("top2000 fallback len = %d, want 2000", len(got2000))
	}
	m.scanMode = "top5000"
	got5000 := m.fallbackPorts()
	if len(got5000) != 5000 {
		t.Fatalf("top5000 fallback len = %d, want 5000", len(got5000))
	}
	m.scanMode = "custom"
	m.portRange = "80,161,8443-8445"
	gotCustom := m.fallbackPorts()
	if len(gotCustom) != 5 || gotCustom[0] != 80 || gotCustom[1] != 161 {
		t.Fatalf("custom fallback = %v", gotCustom)
	}
	m.scanMode = "full"
	if got := m.fallbackPorts(); len(got) != 65535 {
		t.Fatalf("full fallback len = %d", len(got))
	}
}

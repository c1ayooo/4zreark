package service

import (
	"testing"

	"github.com/c1ayooo/4zreark/internal/recon/udpprobe"
)

func TestUDPPortsForTask(t *testing.T) {
	def := udpPortsForTask("", 0)
	if len(def) != len(udpprobe.DefaultPorts) {
		t.Fatalf("default udp ports = %v", def)
	}
	if got := udpPortsForTask("top1000", 0); len(got) != len(udpprobe.DefaultPorts) {
		t.Fatalf("top1000 should use default udp set: %v", got)
	}
	if got := udpPortsForTask("", 161); len(got) != 1 || got[0] != 161 {
		t.Fatalf("explicit snmp port = %v", got)
	}
	if got := udpPortsForTask("", 443); len(got) != 0 {
		t.Fatalf("explicit tcp port must not yield udp probes: %v", got)
	}
	if got := udpPortsForTask("80,161,5353,8080", 0); len(got) != 2 || got[0] != 161 || got[1] != 5353 {
		t.Fatalf("custom udp ports = %v", got)
	}
}

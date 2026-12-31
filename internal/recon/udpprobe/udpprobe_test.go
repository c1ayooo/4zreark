package udpprobe

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

func berTLV(tag byte, val []byte) []byte {
	out := []byte{tag}
	l := len(val)
	switch {
	case l < 0x80:
		out = append(out, byte(l))
	case l < 0x100:
		out = append(out, 0x81, byte(l))
	default:
		out = append(out, 0x82, byte(l>>8), byte(l))
	}
	return append(out, val...)
}

func buildSNMPResponse(sysDescr string, errStatus int) []byte {
	oid := berTLV(0x06, snmpSysDescrOID)
	value := berTLV(0x04, []byte(sysDescr))
	varbind := berTLV(0x30, append(oid, value...))
	vbl := berTLV(0x30, varbind)
	var pdu []byte
	pdu = append(pdu, berTLV(0x02, []byte{0x01})...)
	pdu = append(pdu, berTLV(0x02, []byte{byte(errStatus)})...)
	pdu = append(pdu, berTLV(0x02, []byte{0x00})...)
	pdu = append(pdu, vbl...)
	msg := berTLV(0x02, []byte{0x00})
	msg = append(msg, berTLV(0x04, []byte("public"))...)
	msg = append(msg, berTLV(0xa2, pdu)...)
	return berTLV(0x30, msg)
}

func TestSNMPRequestAndParse(t *testing.T) {
	if len(snmpSysDescrRequest) != 40 {
		t.Fatalf("snmp request length = %d, want 40", len(snmpSysDescrRequest))
	}
	msg := buildSNMPResponse("Linux test-router 5.10", 0)
	got, ok := parseSNMPResponse(msg)
	if !ok || got != "Linux test-router 5.10" {
		t.Fatalf("parseSNMPResponse = (%q,%v)", got, ok)
	}
	res := analyzeResponse("127.0.0.1", 161, "snmp", msg)
	if res == nil || res.Service != "snmp" || !strings.Contains(res.Finding, "SNMP") || !strings.Contains(res.Detail, "test-router") {
		t.Fatalf("unexpected snmp result: %+v", res)
	}
	if _, ok := parseSNMPResponse(buildSNMPResponse("Linux", 2)); ok {
		t.Fatalf("error-status must be rejected")
	}
	if _, ok := parseSNMPResponse([]byte{0x30, 0x01, 0x00}); ok {
		t.Fatalf("malformed packet must be rejected")
	}
}

func TestAnalyzeNTP(t *testing.T) {
	pkt := make([]byte, 48)
	pkt[0] = 0x24 // VN=4, mode=4 server
	pkt[1] = 2    // stratum 2
	res := analyzeResponse("127.0.0.1", 123, "ntp", pkt)
	if res == nil || !strings.Contains(res.Finding, "NTP") || !strings.Contains(res.Detail, "stratum=2") {
		t.Fatalf("unexpected ntp result: %+v", res)
	}
	pkt[0] = 0x20 // mode=0，不是应答
	if res := analyzeResponse("127.0.0.1", 123, "ntp", pkt); res != nil {
		t.Fatalf("non-response ntp packet must be rejected: %+v", res)
	}
	if res := analyzeResponse("127.0.0.1", 123, "ntp", pkt[:20]); res != nil {
		t.Fatalf("short ntp packet must be rejected")
	}
}

func TestAnalyzeTFTP(t *testing.T) {
	msg := []byte("File not found")
	pkt := append([]byte{0x00, 0x05, 0x00, 0x01}, msg...)
	pkt = append(pkt, 0x00)
	res := analyzeResponse("127.0.0.1", 69, "tftp", pkt)
	if res == nil || res.Service != "tftp" || !strings.Contains(res.Detail, "File not found") {
		t.Fatalf("unexpected tftp result: %+v", res)
	}
	if res := analyzeResponse("127.0.0.1", 69, "tftp", []byte{0x00, 0x01}); res != nil {
		t.Fatalf("short tftp packet must be rejected")
	}
}

func TestParseNBNSResponse(t *testing.T) {
	req := nbnsNodeStatusRequest()
	resp := make([]byte, 0, 128)
	resp = append(resp, 0x12, 0x34, 0x85, 0x00)
	resp = append(resp, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
	resp = append(resp, req[12:]...) // 原样回显问题段
	// answer: name pointer -> offset 12; NBSTAT IN; TTL 0; RDLEN = 1 + 18
	resp = append(resp, 0xc0, 0x0c, 0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
	resp = append(resp, 0x00, 0x13, 0x01)
	entry := make([]byte, 18)
	copy(entry[:15], "TESTHOST       ")
	entry[15] = 0x00
	resp = append(resp, entry...)

	name, ok := parseNBNSResponse(resp)
	if !ok || name != "TESTHOST" {
		t.Fatalf("parseNBNSResponse = (%q,%v)", name, ok)
	}
	res := analyzeResponse("127.0.0.1", 137, "nbns", resp)
	if res == nil || !strings.Contains(res.Detail, "TESTHOST") {
		t.Fatalf("unexpected nbns result: %+v", res)
	}
	if _, ok := parseNBNSResponse(resp[:20]); ok {
		t.Fatalf("truncated nbns packet must be rejected")
	}
}

func buildMDNSResponse() []byte {
	q := encodeDNSName("_services._dns-sd._udp.local")
	q = append(q, 0x00, 0x0c, 0x00, 0x01)
	h := make([]byte, 12)
	binary.BigEndian.PutUint16(h[4:6], 1)
	binary.BigEndian.PutUint16(h[6:8], 1)
	h[2] = 0x84
	out := append(h, q...)
	out = append(out, 0xc0, 0x0c, 0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78)
	rd := encodeDNSName("_http._tcp.local")
	out = append(out, byte(len(rd)>>8), byte(len(rd)))
	out = append(out, rd...)
	return out
}

func TestDNSAnswerNames(t *testing.T) {
	names := dnsAnswerNames(buildMDNSResponse())
	if len(names) != 1 || names[0] != "_http._tcp.local" {
		t.Fatalf("dnsAnswerNames = %v", names)
	}
	// 不是应答（QR=0）不解析
	if names := dnsAnswerNames(mdnsServicesRequest()); len(names) != 0 {
		t.Fatalf("query must have no answer names: %v", names)
	}
}

func TestServicesForPorts(t *testing.T) {
	got := ServicesForPorts([]int{5353, 80, 161, 80, 161, 69})
	want := []int{5353, 161, 69}
	if len(got) != len(want) {
		t.Fatalf("ServicesForPorts = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("ServicesForPorts = %v, want %v", got, want)
		}
	}
	if !SupportedService("MDNS") || SupportedService("redis") {
		t.Fatalf("SupportedService mismatch")
	}
}

func TestScanMDNSLoopback(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353})
	if err != nil {
		t.Skipf("cannot bind 127.0.0.1:5353 udp: %v", err)
	}
	defer srv.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			_ = srv.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, addr, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n >= 12 {
				resp := buildMDNSResponse()
				_, _ = srv.WriteToUDP(resp, addr)
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	results := Scan(ctx, "127.0.0.1", []int{5353, 80}, Options{Timeout: 1500 * time.Millisecond, Concurrency: 4})
	if len(results) != 1 {
		t.Fatalf("expected 1 mdns result, got %+v", results)
	}
	if results[0].Service != "mdns" || !strings.Contains(results[0].Finding, "mDNS") {
		t.Fatalf("unexpected mdns result: %+v", results[0])
	}
}

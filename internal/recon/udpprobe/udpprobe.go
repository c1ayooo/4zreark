// Package udpprobe 对常见 UDP 服务做只读协议探测。
//
// 补齐文章「UDP（SNMP 161 / mDNS 5353 / 服务发现）」的盲区：TCP connect
// 扫描看不到 UDP，svcid 也只做 TCP 协议识别。这里只发送只读查询报文：
//   - SNMP 161：v1 GET sysDescr.0（community=public），仅读取系统描述；
//   - NTP 123：客户端模式请求，验证是否有 NTP 应答；
//   - TFTP 69：读取一个不存在的文件名，根据 ERROR/DATA 应答判断服务开放；
//   - NBNS 137：NBSTAT 节点状态查询，读取主机名表；
//   - mDNS 5353：`_services._dns-sd._udp.local` PTR 查询，收集应答服务名。
//
// 所有探测都有读取超时，不写数据、不触发任何变更。
package udpprobe

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Result 单条 UDP 暴露面结论。
type Result struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Service string `json:"service"`
	Finding string `json:"finding"`
	Detail  string `json:"detail"`
}

// Options 扫描参数。
type Options struct {
	Timeout     time.Duration // 单次探测读写超时，<=0 按 2s
	Concurrency int           // 并发 worker 数，<=0 按 16
}

// DefaultPorts UDP 探测默认端口集合。
var DefaultPorts = []int{69, 123, 137, 161, 5353}

// PortServices 端口 → 服务名（只收录有只读探测实现的服务）。
var PortServices = map[int]string{
	69:   "tftp",
	123:  "ntp",
	137:  "nbns",
	161:  "snmp",
	5353: "mdns",
}

// SupportedService 服务名是否有 UDP 探测实现。
func SupportedService(service string) bool {
	switch strings.ToLower(strings.TrimSpace(service)) {
	case "tftp", "ntp", "nbns", "snmp", "mdns":
		return true
	}
	return false
}

// ServicesForPorts 从端口列表里筛出有 UDP 探测的端口（保序去重）。
func ServicesForPorts(ports []int) []int {
	seen := map[int]bool{}
	out := make([]int, 0, len(DefaultPorts))
	for _, p := range ports {
		if seen[p] {
			continue
		}
		if _, ok := PortServices[p]; !ok {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// Scan 对单主机的一组 UDP 端口并发探测，只返回有应答且解析成功的结论。
func Scan(ctx context.Context, host string, ports []int, opts Options) []Result {
	if host == "" || len(ports) == 0 {
		return nil
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 2 * time.Second
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 16
	}
	jobs := make(chan int)
	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		results []Result
	)
	for i := 0; i < opts.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for port := range jobs {
				service := PortServices[port]
				if service == "" {
					continue
				}
				select {
				case <-ctx.Done():
					return
				default:
				}
				if r := probe(ctx, host, port, service, opts.Timeout); r != nil {
					mu.Lock()
					results = append(results, *r)
					mu.Unlock()
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, port := range ports {
			select {
			case jobs <- port:
			case <-ctx.Done():
				return
			}
		}
	}()
	wg.Wait()
	return results
}

func probe(ctx context.Context, host string, port int, service string, timeout time.Duration) *Result {
	payload := requestFor(service)
	if payload == nil {
		return nil
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "udp4", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil
	}
	defer conn.Close()

	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(payload); err != nil {
		return nil
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil || n <= 0 {
		return nil
	}
	return analyzeResponse(host, port, service, buf[:n])
}

func requestFor(service string) []byte {
	switch service {
	case "snmp":
		return snmpSysDescrRequest
	case "ntp":
		return ntpClientRequest()
	case "tftp":
		return tftpRRQRequest()
	case "nbns":
		return nbnsNodeStatusRequest()
	case "mdns":
		return mdnsServicesRequest()
	}
	return nil
}

func analyzeResponse(host string, port int, service string, pkt []byte) *Result {
	switch service {
	case "snmp":
		sysDescr, ok := parseSNMPResponse(pkt)
		if !ok {
			return nil
		}
		return &Result{
			Host: host, Port: port, Service: "snmp",
			Finding: "SNMP 默认团体字 public 可读系统信息",
			Detail:  "sysDescr: " + truncateRunes(sysDescr, 200),
		}
	case "ntp":
		if len(pkt) < 48 {
			return nil
		}
		mode := pkt[0] & 0x07
		if mode != 4 && mode != 5 {
			return nil
		}
		version := (pkt[0] >> 3) & 0x07
		return &Result{
			Host: host, Port: port, Service: "ntp",
			Finding: "NTP 服务开放（应答客户端查询）",
			Detail:  "版本 v" + strconv.Itoa(int(version)) + " stratum=" + strconv.Itoa(int(pkt[1])),
		}
	case "tftp":
		if len(pkt) < 4 {
			return nil
		}
		opcode := binary.BigEndian.Uint16(pkt[:2])
		if opcode != 5 && opcode != 1 && opcode != 3 {
			return nil
		}
		if opcode == 5 {
			code := binary.BigEndian.Uint16(pkt[2:4])
			msg := strings.TrimRight(string(pkt[4:]), "\x00")
			return &Result{
				Host: host, Port: port, Service: "tftp",
				Finding: "TFTP 服务开放（匿名读取需人工核查）",
				Detail:  "错误码 " + strconv.Itoa(int(code)) + ": " + truncateRunes(msg, 120),
			}
		}
		return &Result{
			Host: host, Port: port, Service: "tftp",
			Finding: "TFTP 服务开放（对不存在文件返回数据）",
			Detail:  "opcode=" + strconv.Itoa(int(opcode)),
		}
	case "nbns":
		name, ok := parseNBNSResponse(pkt)
		if !ok {
			return nil
		}
		return &Result{
			Host: host, Port: port, Service: "nbns",
			Finding: "NetBIOS 名称服务开放（UDP 137 可读主机名信息）",
			Detail:  "主机名: " + truncateRunes(name, 120),
		}
	case "mdns":
		names := dnsAnswerNames(pkt)
		if len(names) == 0 {
			return nil
		}
		return &Result{
			Host: host, Port: port, Service: "mdns",
			Finding: "mDNS 服务发现开放（泄露内部服务列表）",
			Detail:  truncateRunes(strings.Join(names, ", "), 200),
		}
	}
	return nil
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

// ── SNMP ──────────────────────────────────────────────────────────────

// SNMP v1 GetRequest sysDescr.0，community=public。总长 40 字节。
// OID: 1.3.6.1.2.1.1.1.0 → 2b 06 01 02 01 01 01 00
var snmpSysDescrRequest = []byte{
	0x30, 0x26,
	0x02, 0x01, 0x00,
	0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c',
	0xa0, 0x19,
	0x02, 0x01, 0x01,
	0x02, 0x01, 0x00,
	0x02, 0x01, 0x00,
	0x30, 0x0e,
	0x30, 0x0c,
	0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00,
	0x05, 0x00,
}

var snmpSysDescrOID = []byte{0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00}

func berReadTLV(b []byte) (tag byte, val, rest []byte, ok bool) {
	if len(b) < 2 {
		return 0, nil, nil, false
	}
	tag = b[0]
	tagLen := int(b[1])
	off := 2
	if tagLen&0x80 != 0 {
		n := tagLen & 0x7f
		if n == 0 || n > 4 || len(b) < 2+n {
			return 0, nil, nil, false
		}
		tagLen = 0
		for i := 0; i < n; i++ {
			tagLen = tagLen<<8 | int(b[2+i])
		}
		off = 2 + n
	}
	if tagLen < 0 || len(b) < off+tagLen {
		return 0, nil, nil, false
	}
	return tag, b[off : off+tagLen], b[off+tagLen:], true
}

func berIntZero(v []byte) bool {
	for _, x := range v {
		if x != 0 {
			return false
		}
	}
	return true
}

// parseSNMPResponse 解析 SNMPv1/v2c GetResponse，只接受成功的 sysDescr.0 OCTET STRING。
func parseSNMPResponse(pkt []byte) (string, bool) {
	tag, content, rest, ok := berReadTLV(pkt)
	if !ok || tag != 0x30 || len(rest) != 0 {
		return "", false
	}
	// version
	vtag, _, next, ok := berReadTLV(content)
	if !ok || vtag != 0x02 {
		return "", false
	}
	// community
	ctag, _, next2, ok := berReadTLV(next)
	if !ok || ctag != 0x04 {
		return "", false
	}
	// PDU
	ptag, pdu, _, ok := berReadTLV(next2)
	if !ok || (ptag != 0xa2 && ptag != 0xa1) {
		return "", false
	}
	// request-id
	_, _, cur, ok := berReadTLV(pdu)
	if !ok {
		return "", false
	}
	// error-status
	etag, errStatus, cur2, ok := berReadTLV(cur)
	if !ok || etag != 0x02 || !berIntZero(errStatus) {
		return "", false
	}
	// error-index
	_, _, cur3, ok := berReadTLV(cur2)
	if !ok {
		return "", false
	}
	// variable-bindings
	btag, vbl, _, ok := berReadTLV(cur3)
	if !ok || btag != 0x30 {
		return "", false
	}
	vtag2, vb, _, ok := berReadTLV(vbl)
	if !ok || vtag2 != 0x30 {
		return "", false
	}
	otag, oid, vrest, ok := berReadTLV(vb)
	if !ok || otag != 0x06 || !bytes.Equal(oid, snmpSysDescrOID) {
		return "", false
	}
	valTag, val, _, ok := berReadTLV(vrest)
	if !ok || valTag != 0x04 {
		return "", false
	}
	s := sanitizeText(string(val))
	if s == "" {
		return "", false
	}
	return s, true
}

func sanitizeText(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// ── NTP ───────────────────────────────────────────────────────────────

func ntpClientRequest() []byte {
	pkt := make([]byte, 48)
	pkt[0] = 0x1b // LI=0, VN=3, Mode=3(client)
	return pkt
}

// ── TFTP ──────────────────────────────────────────────────────────────

func tftpRRQRequest() []byte {
	out := make([]byte, 0, 40)
	out = append(out, 0x00, 0x01) // RRQ
	out = append(out, []byte("zre-probe-nonexistent")...)
	out = append(out, 0x00)
	out = append(out, []byte("octet")...)
	out = append(out, 0x00)
	return out
}

// ── NBNS ──────────────────────────────────────────────────────────────

func nbnsNodeStatusRequest() []byte {
	out := []byte{0x12, 0x34, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	encoded := []byte{'C', 'K'} // '*' 0x2A 的 first-level 编码
	for i := 0; i < 15; i++ {
		encoded = append(encoded, 'A', 'A')
	}
	out = append(out, 0x20)
	out = append(out, encoded...)
	out = append(out, 0x00)
	out = append(out, 0x00, 0x21, 0x00, 0x01) // NBSTAT, IN
	return out
}

// parseNBNSResponse 解析 NBSTAT 节点状态应答，返回第一个工作站名。
func parseNBNSResponse(pkt []byte) (string, bool) {
	if len(pkt) < 12 {
		return "", false
	}
	if pkt[0] != 0x12 || pkt[1] != 0x34 {
		return "", false
	}
	if pkt[2]&0x80 == 0 {
		return "", false
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	an := int(binary.BigEndian.Uint16(pkt[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		_, next, ok := readDNSName(pkt, off)
		if !ok || next+4 > len(pkt) {
			return "", false
		}
		off = next + 4
	}
	if off >= len(pkt) {
		return "", false
	}
	for i := 0; i < an; i++ {
		_, next, ok := readDNSName(pkt, off)
		if !ok || next+10 > len(pkt) {
			return "", false
		}
		rtype := binary.BigEndian.Uint16(pkt[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		off = next + 10
		if rdlen < 0 || off+rdlen > len(pkt) {
			return "", false
		}
		rdata := pkt[off : off+rdlen]
		off += rdlen
		if rtype != 0x0021 || len(rdata) < 2 {
			continue
		}
		numNames := int(rdata[0])
		for j := 0; j < numNames; j++ {
			start := 1 + j*18
			if start+18 > len(rdata) {
				break
			}
			entry := rdata[start : start+18]
			name := strings.TrimRight(string(entry[:15]), " \x00")
			if name == "" {
				continue
			}
			return name, true
		}
	}
	return "", false
}

// ── mDNS / DNS 报文 ───────────────────────────────────────────────────

func mdnsServicesRequest() []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[4:6], 1) // QDCOUNT=1
	q := encodeDNSName("_services._dns-sd._udp.local")
	q = append(q, 0x00, 0x0c, 0x00, 0x01) // PTR IN
	return append(msg, q...)
}

func encodeDNSName(name string) []byte {
	out := make([]byte, 0, len(name)+2)
	for _, label := range strings.Split(strings.Trim(name, "."), ".") {
		if label == "" {
			continue
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0x00)
}

// readDNSName 解析（可能压缩的）DNS 名称，返回名称与紧随其后的偏移。
func readDNSName(pkt []byte, off int) (string, int, bool) {
	labels := make([]string, 0, 4)
	next := off
	jumped := false
	jumps := 0
	for {
		if off < 0 || off >= len(pkt) {
			return "", 0, false
		}
		l := int(pkt[off])
		if l == 0 {
			off++
			if !jumped {
				next = off
			}
			return strings.Join(labels, "."), next, true
		}
		if l&0xc0 == 0xc0 {
			if off+1 >= len(pkt) {
				return "", 0, false
			}
			ptr := int(binary.BigEndian.Uint16(pkt[off:off+2]) & 0x3fff)
			if !jumped {
				next = off + 2
				jumped = true
			}
			off = ptr
			jumps++
			if jumps > 10 {
				return "", 0, false
			}
			continue
		}
		if l&0xc0 != 0 || off+1+l > len(pkt) {
			return "", 0, false
		}
		labels = append(labels, string(pkt[off+1:off+1+l]))
		off += 1 + l
		if !jumped {
			next = off
		}
	}
}

// dnsAnswerNames 从 DNS/mDNS 应答里收集 PTR 目标名称（去重）。
func dnsAnswerNames(pkt []byte) []string {
	if len(pkt) < 12 || pkt[2]&0x80 == 0 {
		return nil
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	an := int(binary.BigEndian.Uint16(pkt[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		_, next, ok := readDNSName(pkt, off)
		if !ok || next+4 > len(pkt) {
			return nil
		}
		off = next + 4
	}
	seen := map[string]bool{}
	out := make([]string, 0, an)
	for i := 0; i < an; i++ {
		_, next, ok := readDNSName(pkt, off)
		if !ok || next+10 > len(pkt) {
			break
		}
		rtype := binary.BigEndian.Uint16(pkt[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		off = next + 10
		if rdlen < 0 || off+rdlen > len(pkt) {
			break
		}
		if rtype == 12 {
			name, _, ok := readDNSName(pkt, off)
			if ok && name != "" && !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
		off += rdlen
	}
	return out
}

package models

import (
	"time"

	"github.com/c1ayooo/4zreark/oid"
)

// NodeType represents different types of scanner nodes
type NodeType string

const (
	NodeTypeMaster   NodeType = "master"   // 控制面节点
	NodeTypeWorker   NodeType = "worker"   // 扫描节点
	NodeTypeGeneral  NodeType = "general"  // 通用扫描节点（历史值）
	NodeTypeSpecial  NodeType = "special"  // 专项扫描节点（历史值）
	NodeTypeInternal NodeType = "internal" // 内网节点（历史值）
	// NodeTypeProxy 是代理型出口节点（c 代理型节点）：目标机只跑 rem 服务端、不装
	// worker，平台侧起带凭据的 SOCKS5 出口。max_tasks=0、永不接任务，状态跟随隧道探测。
	NodeTypeProxy NodeType = "proxy"
)

// NodeStatus represents node status
type NodeStatus string

const (
	NodeStatusOnline   NodeStatus = "online"
	NodeStatusOffline  NodeStatus = "offline"
	NodeStatusBusy     NodeStatus = "busy"
	NodeStatusDisabled NodeStatus = "disabled"
)

// ScannerNode represents a distributed scanner node
type ScannerNode struct {
	ID          oid.ObjectID `json:"id" bson:"_id,omitempty"`
	NodeID      string       `json:"node_id" bson:"node_id"` // unique node identifier
	Name        string       `json:"name" bson:"name"`
	Description string       `json:"description" bson:"description"`
	Type        NodeType     `json:"type" bson:"type"`
	Status      NodeStatus   `json:"status" bson:"status"`
	// IsLocal 标记「平台控制面进程自己注册的本机节点」；远程 worker 与手动创建的记录为 false。
	// 由 NodeRuntime 写入，接口不接受外部修改。
	IsLocal bool `json:"is_local" bson:"is_local"`

	// Node Info
	IP      string `json:"ip" bson:"ip"`
	Port    int    `json:"port" bson:"port"`
	Version string `json:"version" bson:"version"`

	// Capabilities
	Capabilities []string `json:"capabilities" bson:"capabilities"` // port_scan, vuln_scan, etc.
	MaxTasks     int      `json:"max_tasks" bson:"max_tasks"`
	CurrentTasks int      `json:"current_tasks" bson:"current_tasks"`

	// System Info
	SystemInfo NodeSystemInfo `json:"system_info" bson:"system_info"`
	// ScanProfile 由服务层按节点 SystemInfo/当前负载/并发槽位实时推导，仅用于展示与下发参考，不落库。
	ScanProfile *ScanProfile `json:"scan_profile,omitempty" bson:"-"`

	// Heartbeat
	LastHeartbeat     time.Time `json:"last_heartbeat" bson:"last_heartbeat"`
	HeartbeatInterval int       `json:"heartbeat_interval" bson:"heartbeat_interval"` // seconds

	// TokenHash 是节点密钥的 SHA-256，密钥原文只在下发时出现一次。
	// 清空 token_hash 并写入 revoked_at 即可让节点无法再连接平台。
	TokenHash string     `json:"-" bson:"token_hash"`
	RevokedAt *time.Time `json:"revoked_at,omitempty" bson:"revoked_at"`

	// Metadata
	Tags      []string  `json:"tags" bson:"tags"`
	CreatedAt time.Time `json:"created_at" bson:"created_at"`
	UpdatedAt time.Time `json:"updated_at" bson:"updated_at"`
}

// NodeSystemInfo represents node system information
type NodeSystemInfo struct {
	OS          string  `json:"os" bson:"os"`
	Arch        string  `json:"arch" bson:"arch"`
	CPUCores    int     `json:"cpu_cores" bson:"cpu_cores"`
	CPUUsage    float64 `json:"cpu_usage" bson:"cpu_usage"`
	MemoryTotal int64   `json:"memory_total" bson:"memory_total"` // bytes
	MemoryUsed  int64   `json:"memory_used" bson:"memory_used"`   // bytes
	MemoryUsage float64 `json:"memory_usage" bson:"memory_usage"` // percent
	// MemoryAvailable 是可用内存（含可回收缓存），推导扫描画像时比 MemoryUsage 更准确。
	MemoryAvailable int64 `json:"memory_available,omitempty" bson:"memory_available,omitempty"` // bytes
	// Load1/5/15 是 1/5/15 分钟平均负载；非 Linux 平台读不到时保持 0。
	Load1     float64 `json:"load1,omitempty" bson:"load1,omitempty"`
	Load5     float64 `json:"load5,omitempty" bson:"load5,omitempty"`
	Load15    float64 `json:"load15,omitempty" bson:"load15,omitempty"`
	DiskTotal int64   `json:"disk_total" bson:"disk_total"` // bytes
	DiskUsed  int64   `json:"disk_used" bson:"disk_used"`   // bytes
	DiskUsage float64 `json:"disk_usage" bson:"disk_usage"` // percent
}

// ScanProfile 是平台按节点硬件与当前负载推导出的扫描力度画像。
// 由 master 在派单时写入 tasks.config.node_profile（远程 worker 不连库，只能随任务下发）；
// 也用于本机执行时在执行器内按本机采集值推导。用户显式任务参数与运行期
// Throttle 覆盖优先级始终高于本画像，AutoThrottle 再在其上做最后自保缩放。
type ScanProfile struct {
	Tier                   string  `json:"tier,omitempty"` // small / medium / large
	NodeID                 string  `json:"node_id,omitempty"`
	CPUCores               int     `json:"cpu_cores,omitempty"`
	MemoryTotal            int64   `json:"memory_total,omitempty"`
	Load1                  float64 `json:"load1,omitempty"`
	ActiveTasks            int     `json:"active_tasks,omitempty"`
	MaxTasks               int     `json:"max_tasks,omitempty"`
	RatePerSec             int     `json:"rate_per_sec,omitempty"`
	TargetDelayMs          int     `json:"target_delay_ms,omitempty"`
	ModuleConcurrency      int     `json:"module_concurrency,omitempty"`
	HostConcurrency        int     `json:"host_concurrency,omitempty"`
	ToolProcessLimit       int     `json:"tool_process_limit,omitempty"`
	ToolThreads            int     `json:"tool_threads,omitempty"`
	FingerprintConcurrency int     `json:"fingerprint_concurrency,omitempty"`
	FingerprintDelayMs     int     `json:"fingerprint_delay_ms,omitempty"`
	PortMode               string  `json:"port_mode,omitempty"`
	Reason                 string  `json:"reason,omitempty"`
}

// Plugin represents a scanner plugin
type Plugin struct {
	ID          oid.ObjectID `json:"id" bson:"_id,omitempty"`
	Name        string       `json:"name" bson:"name"`
	Description string       `json:"description" bson:"description"`
	Author      string       `json:"author" bson:"author"`
	Version     string       `json:"version" bson:"version"`
	Type        string       `json:"type" bson:"type"`         // scanner, processor, reporter
	Language    string       `json:"language" bson:"language"` // go, python

	// Plugin Configuration
	EntryFile string                 `json:"entry_file" bson:"entry_file"`
	Config    map[string]interface{} `json:"config" bson:"config"`

	// Dependencies
	Dependencies []string `json:"dependencies" bson:"dependencies"`

	// Status
	Enabled   bool   `json:"enabled" bson:"enabled"`
	Installed bool   `json:"installed" bson:"installed"`
	Source    string `json:"source" bson:"source"` // official, community, custom

	// Metadata
	Downloads int       `json:"downloads" bson:"downloads"`
	Rating    float64   `json:"rating" bson:"rating"`
	Tags      []string  `json:"tags" bson:"tags"`
	CreatedAt time.Time `json:"created_at" bson:"created_at"`
	UpdatedAt time.Time `json:"updated_at" bson:"updated_at"`
}

// FingerprintRule represents fingerprint detection rules
type FingerprintRule struct {
	ID       oid.ObjectID `json:"id" bson:"_id,omitempty"`
	Name     string       `json:"name" bson:"name"`
	Category string       `json:"category" bson:"category"` // cms, framework, server, os
	Version  string       `json:"version" bson:"version"`

	// Detection Rules
	Rules []FingerprintMatch `json:"rules" bson:"rules"`

	// Metadata
	Enabled   bool      `json:"enabled" bson:"enabled"`
	Source    string    `json:"source" bson:"source"`
	CreatedAt time.Time `json:"created_at" bson:"created_at"`
	UpdatedAt time.Time `json:"updated_at" bson:"updated_at"`
}

// FingerprintMatch represents a single fingerprint matching rule
type FingerprintMatch struct {
	Type     string `json:"type" bson:"type"`                   // header, body, title, icon_hash
	Key      string `json:"key,omitempty" bson:"key,omitempty"` // for header matching
	Pattern  string `json:"pattern" bson:"pattern"`             // regex pattern or hash value
	Operator string `json:"operator" bson:"operator"`           // contains, equals, regex, hash
}

// Dictionary represents wordlist dictionaries
type Dictionary struct {
	ID          oid.ObjectID `json:"id" bson:"_id,omitempty"`
	Name        string       `json:"name" bson:"name"`
	Type        string       `json:"type" bson:"type"` // subdomain, directory, username, password
	Description string       `json:"description" bson:"description"`
	FilePath    string       `json:"file_path" bson:"file_path"`
	LineCount   int          `json:"line_count" bson:"line_count"`
	IsBuiltin   bool         `json:"is_builtin" bson:"is_builtin"`
	CreatedBy   oid.ObjectID `json:"created_by" bson:"created_by"`
	CreatedAt   time.Time    `json:"created_at" bson:"created_at"`
	UpdatedAt   time.Time    `json:"updated_at" bson:"updated_at"`
}

// Collection names for scanner components
const (
	CollectionNodes            = "scanner_nodes"
	CollectionPlugins          = "plugins"
	CollectionFingerprintRules = "fingerprint_rules"
	CollectionDictionaries     = "dictionaries"
)

// Package toolruntime 统一管理外部扫描工具二进制（gogo / spray / katana / rem）：
// 版本发现、下载校验、staged 安装、回滚与路径解析。
//
// 设计约束：
//   - 更新永不阻断扫描：解析不到托管二进制时回退 vendored tools/<os>/ 与 PATH；
//   - 换版前先过探针（版本可执行 + 我们使用的 flag 仍存在），失败保持旧版；
//   - nuclei 不在本包管理范围：PoC 执行已切换为进程内 neutron 引擎
//     （internal/pocengine），无二进制，也就没有下载/更新/回滚。
package toolruntime

import (
	"fmt"
	"runtime"
	"strings"
)

// ArchiveKind release 资产的形态。chainreactors 系按平台出裸二进制，
// projectdiscovery 系出 zip；下载后按魔数嗅探，这里只是缺省值。
type ArchiveKind string

const (
	ArchiveRaw   ArchiveKind = "raw"
	ArchiveZip   ArchiveKind = "zip"
	ArchiveTarGz ArchiveKind = "tar.gz"
)

// ToolSpec 描述一个受管工具。AssetName/ChecksumAsset 必须覆盖
// windows（带 .exe 后缀）与 darwin/arm64 等平台差异，不支持时返回错误。
type ToolSpec struct {
	Name        string
	Repo        string // "chainreactors/gogo"
	Description string

	DefaultVersion string // 首次安装的 pin 版本
	MinVersion     string // 低于该版本的 release 一律忽略（semver）

	// AssetName 返回 release 里对应平台的资产文件名。
	AssetName func(version, goos, goarch string) (string, error)
	// ChecksumAsset 返回 sha256 清单资产名（与平台无关）。
	ChecksumAsset string
	Archive       ArchiveKind

	// VersionProbeArgs 运行后能打印版本号的参数（尽力而为，不作为门）。
	VersionProbeArgs []string
	// HelpArgs 运行后打印用法/flag 列表的参数，flag 探针的门。
	HelpArgs []string

	// RequiredFlags 是各 runner buildArgs 实际使用的 flag 全集。
	// 换版前跑 HelpArgs 断言全部仍在；上游改名会在更新门被拦下。
	// 新增 flag 用法时同步维护这里（与 runner 代码同仓同评审）。
	RequiredFlags []string

	// AutoUpdateByDefault 新建状态时 auto_update 的初始值。
	// 依赖 fork 补丁的工具（rem）必须默认关：自动升到官方版会把数据面搞断。
	AutoUpdateByDefault bool

	// PinnedChecksums 把「DefaultVersion 的官方 sha256」钉在代码里，key 是
	// "goos/goarch"（如 "linux/amd64"）。release 的 checksums 清单与二进制
	// 同源自同一个 release，第三方镜像可以同时替换两者让 sha256 比对照常
	// 通过（审阅 M14）——钉官方哈希是唯一不依赖镜像诚信的锚。
	// 仅在安装版本 == DefaultVersion 时生效；升级到未钉的新版本回退 release
	// 清单校验的既有流程。哈希取自官方 release 资产（清单或资产本体），
	// 升级 DefaultVersion 时同笔更新这里的值。
	PinnedChecksums map[string]string
}

// Specs 是受管工具注册表；顺序即 /api/tools 列表顺序。
var Specs = []ToolSpec{
	{
		Name:        "gogo",
		Repo:        "chainreactors/gogo",
		Description: "端口扫描与服务/协议识别",
		// 与 tools/linux 下 vendored 版本一致（2026-10 校验）
		DefaultVersion: "2.15.0",

		AssetName: func(version, goos, goarch string) (string, error) {
			name := fmt.Sprintf("gogo_%s_%s", goos, goarch)
			if goos == "windows" {
				name += ".exe"
			}
			return name, nil
		},
		ChecksumAsset:    "gogo_checksums.txt",
		Archive:          ArchiveRaw,
		VersionProbeArgs: []string{"-v"},
		HelpArgs:         []string{"-h"},

		// scanner/portscan/gogo_runner.go ScanPorts；--proxy 是任务出口（c 代理型节点，
		// 任务带 egress_id 时经 SOCKS5 出网，经代理只能 connect 探测）
		RequiredFlags:       []string{"-i", "-p", "-o", "-t", "-d", "--proxy"},
		AutoUpdateByDefault: true,
		// 官方 v2.15.0 gogo_checksums.txt（2026-12-25 取值）
		PinnedChecksums: map[string]string{
			"linux/amd64": "3b51080a909023f7d484e2443740b572307ce0054eb9e32d98f0a06bfcd2db90",
			"linux/arm64": "f34e248bc1d0f8e18101655850082b9f48f5f9f5a102cbac107086f3798c20a9",
		},
	},
	{
		Name:        "spray",
		Repo:        "chainreactors/spray",
		Description: "目录爆破（JSON 输出）",
		// 注意：spray 的 release 按 created_at 排序 latest 是 v0.3.2，
		// semver 最大是 v1.3.2；更新检查按 semver 取最大且默认只升不降。
		DefaultVersion: "1.3.2",

		AssetName: func(version, goos, goarch string) (string, error) {
			name := fmt.Sprintf("spray_%s_%s", goos, goarch)
			if goos == "windows" {
				name += ".exe"
			}
			return name, nil
		},
		ChecksumAsset:    "spray_checksums.txt",
		Archive:          ArchiveRaw,
		VersionProbeArgs: nil, // spray v1.3.2 无版本打印参数，版本以 release tag 为准
		HelpArgs:         []string{"-h"},

		// scanner/webscan/spray.go buildArgs（单目标/批量两条路径）；--proxy 是任务出口
		// （c 代理型节点）
		RequiredFlags: []string{"-u", "-l", "-t", "-j", "-f", "--no-color", "--no-bar",
			"-d", "-D", "--rate-limit", "--depth", "--finger", "--crawl", "--bak",
			"--common", "--proxy"},
		AutoUpdateByDefault: true,
		// 官方 v1.3.2 spray_checksums.txt（2026-12-25 取值）
		PinnedChecksums: map[string]string{
			"linux/amd64": "ca9fa3b885a52fe28321dc6aad8a68cb2fc028cd45cff5abf9822fdf3af179ef",
			"linux/arm64": "3f050d1d3daf4866010f5bb6779e79dfe50ab7b77bbba6a4961b47fb3b4d6c38",
		},
	},
	{
		Name:           "katana",
		Repo:           "projectdiscovery/katana",
		Description:    "Web 爬虫（JSONL 输出）",
		DefaultVersion: "1.8.0",

		AssetName: func(version, goos, goarch string) (string, error) {
			if goos == "darwin" && (goarch == "386" || goarch == "arm") {
				return "", fmt.Errorf("katana 没有 darwin/%s 官方构建", goarch)
			}
			return fmt.Sprintf("katana_%s_%s_%s.zip", trimV(version), goos, goarch), nil
		},
		ChecksumAsset:    "", // v1.8.0 实测无 checksums 清单资产，靠 PinnedChecksums 校验
		Archive:          ArchiveZip,
		VersionProbeArgs: []string{"-version"},
		HelpArgs:         []string{"-h"},

		// scanner/webscan/katana.go commonArgs + 单目标/列表参数；
		// -headless 系是 SPA 分流（crawler_module looksLikeSPA）实际使用的 flag，
		// 上游删改会在更新门被拦下，避免静默丢掉 headless 能力；-proxy 是任务出口
		// （c 代理型节点）。
		RequiredFlags: []string{"-d", "-c", "-timeout", "-rl", "-fs", "-H", "-silent",
			"-jsonl", "-ob", "-or", "-ef", "-jc", "-jsl", "-kf", "-o", "-u", "-list",
			"-headless", "-no-sandbox", "-xhr", "-sc", "-proxy"},
		AutoUpdateByDefault: true,
		// 官方 v1.8.0 release 资产本体 sha256（2026-12-25 取值；该版本无清单，
		// 不 pin 就只能走 ALLOW_UNCHECKED 放行——首次安装必被拒）。
		PinnedChecksums: map[string]string{
			"linux/amd64": "cb027ae99d0757061b70c07a15c7a80f62c5a535ab52c4a329f80c4b0a7309d2",
			"linux/arm64": "80e269210727a855511ffac8dfb01297b2344742acec71a35e8ba4a67a90f0f2",
		},
	},
	{
		Name:           "httpx",
		Repo:           "projectdiscovery/httpx",
		Description:    "HTTP 探活与标题/指纹/状态码富化（JSON 输出）",
		DefaultVersion: "1.6.0",

		AssetName: func(version, goos, goarch string) (string, error) {
			if goos == "darwin" && (goarch == "386" || goarch == "arm") {
				return "", fmt.Errorf("httpx 没有 darwin/%s 官方构建", goarch)
			}
			return fmt.Sprintf("httpx_%s_%s_%s.zip", trimV(version), goos, goarch), nil
		},
		ChecksumAsset:    "", // 清单名带版本号，checksumAssetName 动态拼
		Archive:          ArchiveZip,
		VersionProbeArgs: []string{"-version"},
		HelpArgs:         []string{"-h"},

		// scanner/webscan/httpx_cli.go buildArgs；上游改名会在更新门被拦下。
		RequiredFlags: []string{"-l", "-json", "-silent", "-title", "-tech-detect",
			"-status-code", "-web-server", "-follow-redirects", "-H", "-o",
			"-threads", "-rate-limit", "-timeout", "-no-color"},
		AutoUpdateByDefault: true,
		// 官方 v1.6.0 httpx_1.6.0_checksums.txt（2026-12-25 取值）
		PinnedChecksums: map[string]string{
			"linux/amd64": "a209fbf6eb95cdfb3be9a90a1a57463c6dd1879a56ca32bb4a39cc55d9b0754d",
			"linux/arm64": "4fa8b296754c52da6fcc987870295e4159a15deeb3aa3a230f50cd208f72ef62",
		},
	},
	{
		Name:           "rem",
		Repo:           "chainreactors/rem",
		Description:    "节点部署反向隧道（gost 替代）",
		DefaultVersion: "0.3.0",

		AssetName: func(version, goos, goarch string) (string, error) {
			name := fmt.Sprintf("rem_%s_%s", goos, goarch)
			if goos == "windows" {
				name += ".exe"
			}
			return name, nil
		},
		ChecksumAsset:    "rem_checksums.txt",
		Archive:          ArchiveRaw,
		VersionProbeArgs: []string{"--version"},
		HelpArgs:         []string{"-h"},

		// api/node_tunnel.go：目标侧 -s -k，master 侧 -c -r port://监听/目标。
		// 重要：反向转发依赖 fork 补丁（~/rem 仓 4f21541，官方 v0.3.0 数据面不通）；
		// 官方发布修复后可直接换回官方 release。
		RequiredFlags: []string{"-s", "-c", "-r", "-k"},
		// 官方 v0.3.0 rem_checksums.txt（2026-12-25 取值）。
		// 注意 pin 的是「官方 release」：vendored 的 fork 二进制不经过 toolruntime 校验。
		PinnedChecksums: map[string]string{
			"linux/amd64": "25250865bd719fd31e637f60a13419a1774111e3738a2feb5edd53aa2faed3ae",
			"linux/arm64": "7b973c71905d8dd5c80c9d0ee5d560a2f55198b7289c41d9399b77226fd5554d",
		},
	},
}

var specByName = func() map[string]ToolSpec {
	m := make(map[string]ToolSpec, len(Specs))
	for _, s := range Specs {
		m[s.Name] = s
	}
	return m
}()

// Spec 返回工具规格；不存在时第二返回值为 false。
func Spec(name string) (ToolSpec, bool) {
	s, ok := specByName[name]
	return s, ok
}

// SpecNames 受管工具名列表。
func SpecNames() []string {
	names := make([]string, 0, len(Specs))
	for _, s := range Specs {
		names = append(names, s.Name)
	}
	return names
}

// checksumAssetName 解析某版本对应的 sha256 清单资产名。
func (t ToolSpec) checksumAssetName(version string) string {
	switch t.Name {
	case "katana":
		return fmt.Sprintf("katana-%s-checksums.txt", trimV(version))
	case "httpx":
		// projectdiscovery 系的清单名是 <tool>_<ver>_checksums.txt。
		return fmt.Sprintf("%s_%s_checksums.txt", t.Name, trimV(version))
	}
	return t.ChecksumAsset
}

func trimV(v string) string {
	return strings.TrimPrefix(strings.TrimSpace(v), "v")
}

// OSDir 平台到目录名的映射，与 tools/<os>/ 约定一致。
func OSDir(goos string) string {
	switch goos {
	case "darwin", "linux":
		return goos
	case "windows":
		return "win"
	default:
		return "linux"
	}
}

func exeName(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}

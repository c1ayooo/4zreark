// 目标解析与范围比对公共库：策略下发（PolicyPage）与一步式建组（QuickStartDialog）
// 共用同一份口径。此前 detectTargetType/parseTargets 在 PolicyPage 与 TaskCreateForm
// 各写一份——同一件事两个写入口必然分叉（AGENTS §3.1 useSeedWrite 的教训），收敛到这里。
// v1.6.2 对齐（arl-baseline §2「v1.6.2 增量」）：同 C 段 IP 区间简写前端展开为最少 CIDR；
// 跨 C 全区间不采纳（授权边界要求目标可枚举）。

export type TargetKind = 'domain' | 'ip' | 'cidr' | 'url' | 'cidr-interval' | 'unknown'

const IP_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/
const DOMAIN_RE =
  /^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$/
// 同 C 段简写：a.b.c.lo-hi（如 192.0.2.1-15）
const SAME_C_INTERVAL_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})-(\d{1,3})$/

function isIPv4(s: string): boolean {
  const m = IP_RE.exec(s)
  if (!m) return false
  return m.slice(1).every((o) => Number(o) <= 255)
}

export function detectTargetType(target: string): TargetKind {
  if (isIPv4(target)) return 'ip'
  if (/^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/.test(target)) return 'cidr'
  if (SAME_C_INTERVAL_RE.test(target)) return 'cidr-interval'
  if (/^https?:\/\//.test(target)) return 'url'
  if (DOMAIN_RE.test(target)) return 'domain'
  return 'unknown'
}

/** 去重切分：换行 / 逗号（全半角）/ 空白 */
export function parseTargets(text: string): string[] {
  return [...new Set(text.split(/[\n,，\s]+/).map((t) => t.trim()).filter(Boolean))]
}

/** URL → 主机名（去 scheme / 端口 / 路径）；非 URL 原样返回。 */
export function urlToHost(target: string): string {
  if (!/^https?:\/\//.test(target)) return target
  try {
    const u = new URL(target)
    return u.hostname
  } catch {
    return target.replace(/^https?:\/\//, '').split(/[/:?#]/)[0] || target
  }
}

/** [lo, hi] → 最少 CIDR 列表（标准 range-to-CIDR：从 lo 取最大对齐块直至 hi）。 */
export function rangeToCidrs(lo: number, hi: number, base: string): string[] {
  const out: string[] = []
  let start = lo
  while (start <= hi) {
    // 当前 start 最大对齐块大小
    let size = 1
    while ((start & (size * 2 - 1)) === 0 && start + size * 2 - 1 <= hi) size *= 2
    let bits = 32
    while (size > 1) {
      size /= 2
      bits -= 1
    }
    out.push(`${base}.${start}/${bits}`)
    start += 1 << (32 - bits)
  }
  return out
}

/**
 * 同 C 段区间简写 → 最少 CIDR 列表；基址八位组越界 / lo>hi / 跨 C（hi≥256 视为越界）
 * 返回 null（调用方按 invalid 处理并提示改用 CIDR）。
 */
export function expandSameCInterval(target: string): string[] | null {
  const m = SAME_C_INTERVAL_RE.exec(target)
  if (!m) return null
  const base = `${m[1]}.${m[2]}.${m[3]}`
  const octets = [m[1], m[2], m[3]].map(Number)
  const lo = Number(m[4])
  const hi = Number(m[5])
  if (octets.some((o) => o > 255) || lo > 255 || hi > 255 || lo > hi) return null
  return rangeToCidrs(lo, hi, base)
}

export interface QuickTargetBuckets {
  domains: string[]
  cidrs: string[]
  invalid: string[]
}

/**
 * 一步式建组的目标分桶：种子只收 domain / cidr 两类——IP 记为 `x.x.x.x/32`，
 * URL 取主机后按域名 / IP 归桶，同 C 区间展开为 CIDR；其余原样进 invalid。
 */
export function bucketQuickStartTargets(text: string): QuickTargetBuckets {
  const buckets: QuickTargetBuckets = { domains: [], cidrs: [], invalid: [] }
  for (const raw of parseTargets(text)) {
    const kind = detectTargetType(raw)
    switch (kind) {
      case 'domain':
        buckets.domains.push(raw)
        break
      case 'ip':
        buckets.cidrs.push(`${raw}/32`)
        break
      case 'cidr':
        buckets.cidrs.push(raw)
        break
      case 'cidr-interval': {
        const cidrs = expandSameCInterval(raw)
        if (cidrs) buckets.cidrs.push(...cidrs)
        else buckets.invalid.push(raw)
        break
      }
      case 'url': {
        const host = urlToHost(raw)
        if (detectTargetType(host) === 'ip') buckets.cidrs.push(`${host}/32`)
        else if (detectTargetType(host) === 'domain') buckets.domains.push(host)
        else buckets.invalid.push(raw)
        break
      }
      default:
        buckets.invalid.push(raw)
    }
  }
  return buckets
}

// —— 越界软预检（策略下发；纯前端提示，不替代后端校验）——

export interface ScopeIndex {
  /** 种子域名 ∪ 站点 host/根域：目标等于或为其子域即在范围内 */
  domains: Set<string>
  /** 种子 CIDR（含种子 IP 的 /32）：点分十进制 IPv4 按位比对 */
  cidrs: string[]
}

export function buildScopeIndex(
  seeds: Array<{ kind: string; value: string }>,
  sites: Array<{ host?: string; root_domain?: string }>
): ScopeIndex {
  const domains = new Set<string>()
  const cidrs: string[] = []
  for (const s of seeds) {
    if (s.kind === 'domain') domains.add(s.value.toLowerCase())
    else if (s.kind === 'cidr') cidrs.push(s.value)
    else if (s.kind === 'company' || s.kind === 'cert') continue
  }
  for (const site of sites) {
    if (site.host) domains.add(site.host.toLowerCase())
    if (site.root_domain) domains.add(site.root_domain.toLowerCase())
  }
  return { domains, cidrs }
}

function ipInCidr(ip: string, cidr: string): boolean {
  const [range, bitsRaw] = cidr.split('/')
  const bits = Number(bitsRaw)
  if (!isIPv4(ip) || !isIPv4(range) || !Number.isInteger(bits) || bits < 0 || bits > 32) return false
  const toInt = (s: string) =>
    (s.match(/\d+/g) ?? []).reduce((acc, o) => (acc << 8) + Number(o), 0) >>> 0
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0
  return ((toInt(ip) ^ toInt(range)) & mask) === 0
}

function inDomainScope(target: string, domains: Set<string>): boolean {
  const t = target.toLowerCase()
  for (const d of domains) {
    if (t === d || t.endsWith(`.${d}`)) return true
  }
  return false
}

/** 越界目标：不在 种子域名∪站点域名 后缀树、也不落在任何种子 CIDR 内。 */
export function filterOutOfScope(targets: string[], idx: ScopeIndex): string[] {
  return targets.filter((t) => {
    const kind = detectTargetType(urlToHost(t))
    if (kind === 'cidr') {
      // 网段与范围做交集判定过重（软预检），任一包含该网段网络地址即视为在界内
      const [network] = t.split('/')
      return !idx.cidrs.some((c) => ipInCidr(network, c))
    }
    if (kind === 'ip') return !idx.cidrs.some((c) => ipInCidr(t, c))
    if (kind === 'cidr-interval') return false // 已展开为 CIDR 后才会到这里
    return !inDomainScope(urlToHost(t), idx.domains)
  })
}

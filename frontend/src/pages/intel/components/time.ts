// 时间与数值显示口径（docs/UI-DESIGN.md §8 格式）：
// 日期 YYYY-MM-DD；时间 MM-DD HH:mm；相对时间 N分钟前 / N小时前 / 今天 HH:mm；
// 百分比与 CVSS 一位小数；数字用 tabular-nums 由外层样式负责。

export function fmtDate(value?: string | null): string {
  if (!value) return '—'
  const d = new Date(value)
  if (Number.isNaN(d.getTime())) return '—'
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`
}

export function fmtDateTime(value?: string | null): string {
  if (!value) return '—'
  const d = new Date(value)
  if (Number.isNaN(d.getTime())) return '—'
  const p = (n: number) => String(n).padStart(2, '0')
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`
}

/** 相对时间：N分钟前 / N小时前 / 今天 HH:mm / 超过今天回退 YYYY-MM-DD */
export function fmtRelative(value?: string | null, now = new Date()): string {
  if (!value) return '—'
  const d = new Date(value)
  if (Number.isNaN(d.getTime())) return '—'
  const p = (n: number) => String(n).padStart(2, '0')
  const diffMs = now.getTime() - d.getTime()
  const min = Math.floor(diffMs / 60000)
  if (min < 1) return '刚刚'
  if (min < 60) return `${min}分钟前`
  const hour = Math.floor(min / 60)
  if (hour < 24 && d.getDate() === now.getDate()) return `${hour}小时前`
  if (d.getDate() === now.getDate() && d.getMonth() === now.getMonth() && d.getFullYear() === now.getFullYear()) {
    return `今天 ${p(d.getHours())}:${p(d.getMinutes())}`
  }
  return fmtDate(value)
}

/** EPSS：0–1 分数以百分数显示，一位小数（§8） */
export function fmtEpss(epss?: number | null): string | null {
  if (epss == null || Number.isNaN(epss)) return null
  return `${(epss * 100).toFixed(1)}%`
}

/** CVSS：一位小数（§8） */
export function fmtCvss(score?: number | null): string | null {
  if (score == null || Number.isNaN(score)) return null
  return score.toFixed(1)
}

/** 字节数 → 人读大小（4.1 KB / 231.1 KB / 1.2 MB） */
export function fmtBytes(bytes?: number | null): string {
  if (bytes == null || Number.isNaN(bytes) || bytes < 0) return '—'
  if (bytes < 1024) return `${bytes} B`
  const kb = bytes / 1024
  if (kb < 1024) return `${kb.toFixed(1)} KB`
  return `${(kb / 1024).toFixed(1)} MB`
}

export function fmtPct(value?: number | null): string {
  if (value == null || Number.isNaN(value)) return '—'
  return `${Math.round(value)}%`
}

/** 验证形态 → 中文（AGENTS.md §4.6 口径） */
export const VERIFY_FORM_LABELS: Record<string, string> = {
  remote_http: '远程 HTTP / 网络验证',
  remote_net: '非 HTTP 网络协议',
  local: '本地触发',
  logic: '逻辑缺陷（无需流量验证）',
  unknown: '待评',
}

/** 编号类型前缀显示（CVE / QVD / GHSA / EUVD / CNVD / CNNVD…） */
export function idTypeLabel(idType: string): string {
  return idType.trim().toUpperCase()
}

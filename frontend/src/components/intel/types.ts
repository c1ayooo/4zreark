// 洞脉情报公共组件的共享类型与固定口径（docs/UI-DESIGN.md §2.2 / §4.6 / AGENTS.md §4.6）。
// 严重度与成熟度的中文文案是 §8 固定文案，改动需同步 UI-DESIGN.md。

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'unknown'

/** 严重度中文文案（§4.6：严重 / 高危 / 中危 / 低危 / 待评） */
export const SEVERITY_LABELS: Record<Severity, string> = {
  critical: '严重',
  high: '高危',
  medium: '中危',
  low: '低危',
  unknown: '待评',
}

/** 外部源的任意严重度写法 → 统一枚举；认不出按「待评」处理（§4.6 口径） */
export function toSeverity(value?: string | null): Severity {
  const v = (value ?? '').trim().toLowerCase()
  if (['critical', 'crit', '严重'].includes(v)) return 'critical'
  if (['high', '高危'].includes(v)) return 'high'
  if (['medium', 'med', 'moderate', '中危'].includes(v)) return 'medium'
  if (['low', '低危'].includes(v)) return 'low'
  return 'unknown'
}

export type MaturityTier = 'T4' | 'T3' | 'T2' | 'T1' | 'T0'

/** 成熟度中文文案（§2.2：实战验真 / 权威 / 归档 / 线索 / 公告） */
export const TIER_LABELS: Record<MaturityTier, string> = {
  T4: '实战验真',
  T3: '权威',
  T2: '归档',
  T1: '线索',
  T0: '公告',
}

/** 数字或任意写法（t2 / '2'）→ 统一枚举；认不出按 T0 处理 */
export function toTier(value?: string | number | null): MaturityTier {
  if (typeof value === 'number') {
    const t = `T${Math.min(4, Math.max(0, Math.round(value)))}` as MaturityTier
    return t
  }
  const v = (value ?? '').toString().trim().toUpperCase()
  const m = v.match(/^T?([0-4])/)
  return m ? (`T${m[1]}` as MaturityTier) : 'T0'
}

/** 复制到剪贴板；返回是否成功（ insecure 环境下 clipboard API 可能缺失） */
export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    return false
  }
}

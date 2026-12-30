/**
 * 仓级 AI 审计 · 共用展示单元（契约 sentinel-audit.md；视觉沿用 §2.2 软胶囊令牌）
 *
 * 状态口径：会话/单元/链路三层各自的状态 + 链路的 verdict 与 confirmation 两个
 * 正交维度。证据纪律在展示侧同样成立：inconclusive 一律显示「存疑」，绝不渲染成
 * 「安全」；ai_confirmed 是「AI 复核确认」，与机器验证（verified_at）分列。
 */
export type AuditTone = { label: string; cls: string }

const AUDIT_SESSION_STATUS: Record<string, AuditTone> = {
  planning: { label: '规划中', cls: 'border-sky-200 bg-sky-50 text-sky-700 dark:border-sky-800 dark:bg-sky-950/50 dark:text-sky-300' },
  awaiting_approval: { label: '待批准', cls: 'border-amber-200 bg-amber-50 text-amber-700 dark:border-amber-900 dark:bg-amber-950/50 dark:text-amber-300' },
  running: { label: '运行中', cls: 'border-blue-200 bg-blue-50 text-blue-700 dark:border-blue-900 dark:bg-blue-950/50 dark:text-blue-300' },
  paused: { label: '已暂停', cls: 'border-slate-200 bg-slate-50 text-slate-600 dark:border-slate-700 dark:bg-slate-800/60 dark:text-slate-300' },
  completed: { label: '已完成', cls: 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-900 dark:bg-emerald-950/50 dark:text-emerald-300' },
  failed: { label: '失败', cls: 'border-rose-200 bg-rose-50 text-rose-700 dark:border-rose-900 dark:bg-rose-950/50 dark:text-rose-300' },
  cancelled: { label: '已取消', cls: 'border-slate-200 bg-slate-50 text-slate-500 dark:border-slate-700 dark:bg-slate-800/60 dark:text-slate-400' },
  budget_exhausted: { label: '预算耗尽', cls: 'border-orange-200 bg-orange-50 text-orange-700 dark:border-orange-900 dark:bg-orange-950/50 dark:text-orange-300' },
}

export function AuditSessionStatusTag({ status }: { status: string }) {
  const m = AUDIT_SESSION_STATUS[status] ?? { label: status || '未知', cls: 'border-slate-200 bg-slate-50 text-slate-600' }
  return (
    <span className={`inline-flex shrink-0 rounded-full border px-2 py-0.5 text-[11px] font-medium ${m.cls}`}>
      {m.label}
    </span>
  )
}

const AUDIT_UNIT_STATUS: Record<string, AuditTone> = {
  pending: { label: '待执行', cls: 'border-slate-200 bg-slate-50 text-slate-600 dark:border-slate-700 dark:bg-slate-800/60 dark:text-slate-300' },
  running: { label: '执行中', cls: 'border-blue-200 bg-blue-50 text-blue-700 dark:border-blue-900 dark:bg-blue-950/50 dark:text-blue-300' },
  completed: { label: '完成', cls: 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-900 dark:bg-emerald-950/50 dark:text-emerald-300' },
  failed: { label: '失败', cls: 'border-rose-200 bg-rose-50 text-rose-700 dark:border-rose-900 dark:bg-rose-950/50 dark:text-rose-300' },
  skipped: { label: '已跳过', cls: 'border-slate-200 bg-slate-50 text-slate-500 dark:border-slate-700 dark:bg-slate-800/60 dark:text-slate-400' },
  carried_over: { label: '增量继承', cls: 'border-violet-200 bg-violet-50 text-violet-700 dark:border-violet-900 dark:bg-violet-950/50 dark:text-violet-300' },
}

export function AuditUnitStatusTag({ status }: { status: string }) {
  const m = AUDIT_UNIT_STATUS[status] ?? { label: status || '未知', cls: 'border-slate-200 bg-slate-50 text-slate-600' }
  return (
    <span className={`inline-flex shrink-0 rounded-full border px-2 py-0.5 text-[11px] font-medium ${m.cls}`}>
      {m.label}
    </span>
  )
}

const AUDIT_VERDICT: Record<string, AuditTone> = {
  vulnerable: { label: '存在漏洞', cls: 'border-rose-200 bg-rose-50 text-rose-700 dark:border-rose-900 dark:bg-rose-950/50 dark:text-rose-300' },
  not_vulnerable: { label: '不可达', cls: 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-900 dark:bg-emerald-950/50 dark:text-emerald-300' },
  // 证据不足就是存疑：不给「安全」的观感（契约 §0 证据纪律）
  inconclusive: { label: '存疑', cls: 'border-amber-200 bg-amber-50 text-amber-700 dark:border-amber-900 dark:bg-amber-950/50 dark:text-amber-300' },
}

export function AuditVerdictTag({ verdict }: { verdict: string }) {
  if (!verdict) return <span className="text-[10.5px] text-muted-foreground">未分析</span>
  const m = AUDIT_VERDICT[verdict] ?? { label: verdict, cls: 'border-slate-200 bg-slate-50 text-slate-600' }
  return (
    <span className={`inline-flex shrink-0 rounded-full border px-2 py-0.5 text-[11px] font-medium ${m.cls}`}>
      {m.label}
    </span>
  )
}

const AUDIT_CONFIRMATION: Record<string, AuditTone> = {
  ai_confirmed: { label: 'AI 复核确认', cls: 'border-rose-200 bg-rose-50 text-rose-700 dark:border-rose-900 dark:bg-rose-950/50 dark:text-rose-300' },
  ai_refuted: { label: 'AI 复核驳回', cls: 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-900 dark:bg-emerald-950/50 dark:text-emerald-300' },
  inconclusive: { label: '复核存疑', cls: 'border-amber-200 bg-amber-50 text-amber-700 dark:border-amber-900 dark:bg-amber-950/50 dark:text-amber-300' },
  needs_review: { label: '待人工', cls: 'border-violet-200 bg-violet-50 text-violet-700 dark:border-violet-900 dark:bg-violet-950/50 dark:text-violet-300' },
  not_run: { label: '复核中', cls: 'border-sky-200 bg-sky-50 text-sky-700 dark:border-sky-800 dark:bg-sky-950/50 dark:text-sky-300' },
}

export function AuditConfirmationTag({ status }: { status: string }) {
  if (!status || status === '') return <span className="text-[10.5px] text-muted-foreground">未复核</span>
  const m = AUDIT_CONFIRMATION[status] ?? { label: status, cls: 'border-slate-200 bg-slate-50 text-slate-600' }
  return (
    <span className={`inline-flex shrink-0 rounded-full border px-2 py-0.5 text-[11px] font-medium ${m.cls}`}>
      {m.label}
    </span>
  )
}

/** 节点类型的画布配色（链路画布与节点详情共用同一份语义色） */
export const AUDIT_NODE_KIND: Record<string, { label: string; cls: string }> = {
  source: { label: 'Source', cls: 'border-sky-300 bg-sky-50 text-sky-700 dark:border-sky-700 dark:bg-sky-950/60 dark:text-sky-300' },
  entry: { label: 'Entry', cls: 'border-cyan-300 bg-cyan-50 text-cyan-700 dark:border-cyan-700 dark:bg-cyan-950/60 dark:text-cyan-300' },
  flow: { label: 'Flow', cls: 'border-slate-300 bg-slate-50 text-slate-600 dark:border-slate-600 dark:bg-slate-800/60 dark:text-slate-300' },
  guard: { label: 'Guard', cls: 'border-emerald-300 bg-emerald-50 text-emerald-700 dark:border-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-300' },
  sink: { label: 'Sink', cls: 'border-rose-300 bg-rose-50 text-rose-700 dark:border-rose-700 dark:bg-rose-950/60 dark:text-rose-300' },
}

/** token 数中文化：1.4M / 731.6k */
export const fmtTokens = (n?: number | null) => {
  if (typeof n !== 'number' || Number.isNaN(n)) return '—'
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`
  return String(n)
}

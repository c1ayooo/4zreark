import type { MouseEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { cn } from '@/lib/utils'

/**
 * 平台对象芯片（对话模块方案 §2.12）：把工具调用参数与结果里出现的平台对象编号
 * （站点 / 情报 / 任务 / 发现 / 提交 / 资产组）渲染成可点击的编号芯片，点击跳到
 * 对应详情页。链接拼装口径与 lib/notifyLink.ts 一致——只在本站路由内跳转。
 */

export type ChatObjectKind = 'site' | 'intel' | 'task' | 'finding' | 'commit' | 'project'

export interface ChatObjectRef {
  kind: ChatObjectKind
  id: string
}

const KIND_META: Record<
  ChatObjectKind,
  { label: string; hint: string; href: (id: string) => string }
> = {
  site: { label: '站点', hint: '打开资产详情', href: (id) => `/assets/${id}` },
  intel: { label: '情报', hint: '打开情报详情', href: (id) => `/intel/${encodeURIComponent(id)}` },
  task: { label: '任务', hint: '打开任务详情', href: (id) => `/tasks/${id}` },
  // 发现没有单条详情路由：跳发现列表（提交详情页里有完整发现卡）
  finding: { label: '发现', hint: '打开发现列表', href: () => '/sentinel/high-risk' },
  commit: { label: '提交', hint: '打开提交详情', href: (id) => `/sentinel/commits/${id}` },
  project: { label: '资产组', hint: '打开资产组详情', href: (id) => `/projects/${id}` },
}

/** 数值型对象键 → 种类（工具返回 JSON 里的字段名，与 MCP 工具输出一致） */
const NUMERIC_KEYS: Record<string, ChatObjectKind> = {
  site_id: 'site',
  task_id: 'task',
  finding_id: 'finding',
  commit_id: 'commit',
  project_id: 'project',
}
/** 字符串型对象键 → 种类 */
const STRING_KEYS: Record<string, ChatObjectKind> = {
  vp_id: 'intel',
}

const MAX_REFS = 12

/**
 * 从一段（可能被 12KB 截断的）工具参数 / 结果文本里提取平台对象引用。
 * 结果文本是工具返回的 JSON（toolOK 输出）；截断会导致解析失败，此时放弃——
 * 宁可少一枚芯片也不给跳错的对象。提取范围：顶层对象 + 数组元素（两层）。
 */
export function extractObjectRefs(texts: (string | null | undefined)[]): ChatObjectRef[] {
  const seen = new Set<string>()
  const out: ChatObjectRef[] = []
  const push = (kind: ChatObjectKind, id: string) => {
    const key = `${kind}:${id}`
    if (!id || seen.has(key) || out.length >= MAX_REFS) return
    seen.add(key)
    out.push({ kind, id })
  }
  for (const text of texts) {
    const trimmed = (text ?? '').trim()
    if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) continue
    let parsed: unknown
    try {
      parsed = JSON.parse(trimmed)
    } catch {
      continue // 截断的 JSON 解析不了，跳过
    }
    walk(parsed, 0, push)
  }
  return out
}

function walk(node: unknown, depth: number, push: (kind: ChatObjectKind, id: string) => void) {
  if (node == null || typeof node !== 'object' || depth > 3) return
  if (Array.isArray(node)) {
    for (const item of node.slice(0, 50)) walk(item, depth + 1, push)
    return
  }
  const obj = node as Record<string, unknown>
  for (const [key, value] of Object.entries(obj)) {
    const kind = NUMERIC_KEYS[key]
    if (kind && (typeof value === 'number' || typeof value === 'string') && Number(value) > 0) {
      push(kind, String(value))
      continue
    }
    const strKind = STRING_KEYS[key]
    if (strKind && typeof value === 'string' && value) {
      push(strKind, value)
      continue
    }
    if (value && typeof value === 'object') walk(value, depth + 1, push)
  }
}

interface ObjectChipGroupProps {
  refs: ChatObjectRef[]
  className?: string
}

/** 一组对象芯片（一个工具调用的参数 + 结果合并去重后的产物） */
export function ObjectChipGroup({ refs, className }: ObjectChipGroupProps) {
  if (refs.length === 0) return null
  return (
    <div className={cn('flex flex-wrap items-center gap-1', className)}>
      {refs.map((ref) => (
        <ObjectChip key={`${ref.kind}:${ref.id}`} object={ref} />
      ))}
    </div>
  )
}

export default function ObjectChip({ object: ref }: { object: ChatObjectRef }) {
  const navigate = useNavigate()
  const meta = KIND_META[ref.kind]
  const open = (e: MouseEvent) => {
    e.stopPropagation()
    navigate(meta.href(ref.id))
  }
  return (
    <button
      type="button"
      onClick={open}
      title={`${meta.label} ${ref.id}（${meta.hint}）`}
      className="inline-flex h-5 max-w-[180px] items-center gap-1 rounded-chip border border-line bg-page px-1.5 font-mono text-[11px] leading-none text-ink-2 transition-colors hover:border-primary/50 hover:text-ink-1"
    >
      <span className="shrink-0 font-sans text-[10px] text-ink-4">{meta.label}</span>
      <span className="truncate">{ref.id}</span>
    </button>
  )
}

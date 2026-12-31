import { useEffect, useId, useMemo, useRef, useState } from 'react'
import type { ChangeEvent, FocusEvent, KeyboardEvent, MouseEvent as ReactMouseEvent } from 'react'
import { AlertTriangle, X } from 'lucide-react'
import { Tag, Tooltip } from 'antd'
import {
  ASSET_SEARCH_FIELD_MAP,
  analyzeSearchContext,
  applySuggestionToInput,
  buildQueryTagViews,
} from './assetSearchDsl'
import type {
  AssetQueryTagView,
  HelpStage,
  HelpSuggestion,
  QueryTagKind,
  SearchHelpContext,
  StatusTone,
} from './assetSearchDsl'

export * from './assetSearchDsl'

const STAGE_LABEL: Record<HelpStage, string> = {
  field: '① 选择字段',
  operator: '② 选择操作符',
  value: '③ 输入值',
  text: '自由文本',
  complete: '条件已完整',
}

const STATUS_TONE: Record<StatusTone, string> = {
  muted: 'text-muted-foreground',
  success: 'text-emerald-600 dark:text-emerald-400',
  warning: 'text-amber-700 dark:text-amber-400',
  error: 'text-destructive',
}

const KIND_BADGE: Record<HelpSuggestion['kind'], { label: string; className: string }> = {
  field: { label: '字段', className: 'bg-sky-500/15 text-sky-700 dark:text-sky-400' },
  operator: { label: '操作符', className: 'bg-violet-500/15 text-violet-700 dark:text-violet-400' },
  value: { label: '值', className: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400' },
  keyword: { label: '关键词', className: 'bg-muted text-muted-foreground' },
  connector: { label: '连接', className: 'bg-amber-500/15 text-amber-700 dark:text-amber-400' },
}

const TAG_TONE: Record<QueryTagKind, string> = {
  filter: 'border-primary/30 bg-primary/5 font-mono text-foreground',
  keyword: 'border bg-muted/50 text-muted-foreground',
  warning: 'border-transparent bg-amber-500/15 text-amber-700 dark:text-amber-400',
  error: 'border-red-500/40 bg-red-500/10 font-mono text-red-700 dark:text-red-400',
  full: 'border bg-muted/40 font-mono text-foreground',
}

// ---------------------------------------------------------------------------
// 搜索帮助面板（字段 → 操作符 → 值 三段式提示，文档流内渲染，不遮挡输入与结果）
// ---------------------------------------------------------------------------

interface AssetSearchHelpProps {
  context: SearchHelpContext
  listId: string
  activeIndex: number
  onPick: (index: number) => void
  onHover: (index: number) => void
  onClose: () => void
}

export function AssetSearchHelp({ context, listId, activeIndex, onPick, onHover, onClose }: AssetSearchHelpProps) {
  const listRef = useRef<HTMLDivElement | null>(null)
  const { suggestions, field, operator } = context

  useEffect(() => {
    const list = listRef.current
    if (!list || activeIndex < 0) return
    const option = list.querySelector<HTMLElement>(`[data-help-index="${activeIndex}"]`)
    if (option && typeof option.scrollIntoView === 'function') {
      option.scrollIntoView({ block: 'nearest' })
    }
  }, [activeIndex, suggestions])

  const fieldMeta = field ? ASSET_SEARCH_FIELD_MAP.get(field) : undefined
  const footerHint =
    context.stage === 'text'
      ? '↑↓ 选择关键词 · Tab 填入 · Enter 直接搜索 · Esc 关闭'
      : context.stage === 'complete'
        ? '↑↓ 选择连接符 · Enter 搜索 · Tab 填入高亮项 · Esc 关闭'
        : '↑↓ 选择 · Enter / Tab 填入 · Esc 关闭'

  return (
    <div className="overflow-hidden rounded-lg border bg-card text-card-foreground shadow-sm">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 border-b px-3 py-1.5 text-xs">
        <span className="font-medium">搜索帮助</span>
        <span className="rounded bg-muted px-1.5 py-0.5 text-[11px] text-muted-foreground">{STAGE_LABEL[context.stage]}</span>
        {fieldMeta && (
          <span className="inline-flex items-center gap-1">
            <code className="rounded bg-primary/10 px-1.5 py-0.5 font-mono text-[11px] text-primary">{fieldMeta.key}</code>
            <span className="text-muted-foreground">{fieldMeta.label}</span>
            {operator && (
              <code className="rounded bg-violet-500/10 px-1.5 py-0.5 font-mono text-[11px] text-violet-700 dark:text-violet-400">
                {operator}
              </code>
            )}
          </span>
        )}
        <span
          className={`min-w-0 flex-1 truncate ${STATUS_TONE[context.status.tone]}`}
          role="status"
          aria-live="polite"
          title={context.status.text}
        >
          {context.status.text}
        </span>
        <button
          type="button"
          className="rounded p-0.5 text-muted-foreground transition-colors hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
          aria-label="关闭搜索帮助"
          title="关闭搜索帮助（Esc）"
          onMouseDown={(e) => e.preventDefault()}
          onClick={onClose}
        >
          <X className="h-3.5 w-3.5" />
        </button>
      </div>

      <div ref={listRef} id={listId} role="listbox" aria-label="搜索建议（资产 DSL）" className="max-h-64 overflow-y-auto py-1">
        {suggestions.length === 0 ? (
          <div className="px-3 py-2 text-xs text-muted-foreground">{context.emptyHint ?? '没有匹配的建议'}</div>
        ) : (
          suggestions.map((suggestion, index) => {
            const active = index === activeIndex
            const badge = KIND_BADGE[suggestion.kind]
            return (
              <div
                key={suggestion.id}
                id={`${listId}-opt-${index}`}
                role="option"
                aria-selected={active}
                data-help-index={index}
                className={`flex cursor-pointer items-center gap-2 px-3 py-1.5 text-xs ${
                  active ? 'bg-accent text-accent-foreground' : 'hover:bg-muted/60'
                }`}
                onMouseDown={(e) => e.preventDefault()}
                onMouseEnter={() => onHover(index)}
                onClick={() => onPick(index)}
              >
                <span className={`shrink-0 rounded px-1.5 py-0.5 text-[10px] ${badge.className}`}>{badge.label}</span>
                <code className="shrink-0 font-mono text-xs text-foreground">{suggestion.label}</code>
                <span className="min-w-0 flex-1 truncate text-muted-foreground">{suggestion.detail}</span>
                {suggestion.confirmOnly && (
                  <span className="shrink-0 rounded bg-muted px-1 text-[10px] text-muted-foreground">直接搜索</span>
                )}
                {active && <span className="shrink-0 text-[10px] text-muted-foreground">↵</span>}
              </div>
            )
          })
        )}
      </div>

      {context.note && (
        <div className="flex items-start gap-1.5 border-t bg-amber-500/5 px-3 py-1.5 text-[11px] leading-relaxed text-amber-700 dark:text-amber-400">
          <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" />
          <span className="min-w-0 break-words">{context.note}</span>
        </div>
      )}

      <div className="border-t px-3 py-1.5 text-[11px] text-muted-foreground">
        {footerHint}
        {context.stage === 'field' && (
          <span className="ml-2 hidden sm:inline">字段名区分大小写且必须小写；值用双引号包裹，如 host="admin.example.com"</span>
        )}
      </div>
    </div>
  )
}

// ---------------------------------------------------------------------------
// 钩子：输入框事件桥接 + 键盘可访问性（↑↓ / Enter / Tab / Esc）
// ---------------------------------------------------------------------------

export interface UseAssetSearchHelpOptions {
  value: string
  onApply: () => void
  onValueChange: (next: string) => void
  disabled?: boolean
}

export interface AssetSearchHelpInputProps {
  'aria-label': string
  'aria-autocomplete': 'list'
  'aria-expanded': boolean
  'aria-controls': string
  'aria-activedescendant'?: string
}

export function useAssetSearchHelp({ value, onApply, onValueChange, disabled = false }: UseAssetSearchHelpOptions) {
  const rawId = useId()
  const listId = `asset-search-list-${rawId.replace(/[^a-zA-Z0-9_-]/g, '')}`
  const [open, setOpen] = useState(false)
  const [nav, setNav] = useState<number | null>(null)
  const domRef = useRef<HTMLInputElement | null>(null)

  const context = useMemo(() => analyzeSearchContext(value), [value])
  const count = context.suggestions.length
  const activeIndex = useMemo(() => {
    if (nav === null || count === 0) return context.activeIndex
    return ((nav % count) + count) % count
  }, [nav, count, context.activeIndex])

  const closePanel = () => {
    setNav(null)
    setOpen(false)
  }

  const pickSuggestion = (index: number) => {
    const suggestion: HelpSuggestion | undefined = context.suggestions[index]
    if (!suggestion) return
    if (suggestion.confirmOnly) {
      // 关键词已完整输入：确认即按当前文本搜索，不改写输入框
      setNav(null)
      setOpen(false)
      onApply()
      return
    }
    if (disabled) return
    const applied = applySuggestionToInput(value, context.segmentStart, context.stage, suggestion)
    onValueChange(applied.value)
    setNav(null)
    setOpen(true)
    requestAnimationFrame(() => {
      const dom = domRef.current
      if (!dom) return
      dom.focus()
      try {
        dom.setSelectionRange(applied.cursor, applied.cursor)
      } catch {
        // 某些输入类型不支持 selection，忽略
      }
    })
  }

  const handleChange = (e: ChangeEvent<HTMLInputElement>) => {
    domRef.current = e.currentTarget
    onValueChange(e.target.value)
    setNav(null)
    setOpen(true)
  }

  const handleFocus = (e: FocusEvent<HTMLInputElement>) => {
    domRef.current = e.currentTarget
    if (!disabled) setOpen(true)
  }

  const handleBlur = () => {
    setOpen(false)
  }

  const handleKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.nativeEvent.isComposing) return
    if (e.key === 'Escape') {
      if (open) {
        e.preventDefault()
        e.stopPropagation()
        closePanel()
      }
      return
    }
    if (e.key === 'ArrowDown' && !e.shiftKey) {
      if (disabled) return
      if (!open) {
        setOpen(true)
        return
      }
      if (count === 0) return
      e.preventDefault()
      setNav(activeIndex < 0 ? 0 : activeIndex + 1)
      return
    }
    if (e.key === 'ArrowUp' && !e.shiftKey) {
      if (!open || disabled || count === 0) return
      e.preventDefault()
      setNav(activeIndex < 0 ? count - 1 : activeIndex - 1)
      return
    }
    if (e.key === 'Tab' && !e.shiftKey) {
      if (!open || disabled) return
      const active = activeIndex >= 0 ? context.suggestions[activeIndex] : undefined
      if (active && !active.confirmOnly) {
        e.preventDefault()
        pickSuggestion(activeIndex)
      }
      return
    }
    if (e.key === 'Enter') {
      if (disabled) return
      // 始终接管 Enter（Input 自带 onPressEnter 会被屏蔽，且不会重复触发）
      e.preventDefault()
      if (e.shiftKey) {
        closePanel()
        onApply()
        return
      }
      // 帮助面板已关闭（Esc / 点击面板 ×）：恢复原有行为，Enter 直接提交当前查询，由后端 query-check 校验
      if (!open) {
        onApply()
        return
      }
      const active = activeIndex >= 0 ? context.suggestions[activeIndex] : undefined
      if (active && !context.ambiguity) {
        // 高亮建议：字段 / 操作符 / 值 / 连接符 → 填入模板；确认型关键词 → 直接搜索
        pickSuggestion(activeIndex)
        return
      }
      if (active && active.confirmOnly) {
        pickSuggestion(activeIndex)
        return
      }
      // 无高亮建议：只有输入已构成完整查询（或明确为自由文本）时才提交，避免把半截条件发给后端
      if (!context.canApply) return
      closePanel()
      onApply()
    }
  }

  const openPanel = open && !disabled
  const inputAria: AssetSearchHelpInputProps = {
    'aria-label': '资产搜索查询（DSL，字段 操作符 "值"，支持 &&、||、括号）',
    'aria-autocomplete': 'list',
    'aria-expanded': openPanel,
    'aria-controls': listId,
    'aria-activedescendant': openPanel && activeIndex >= 0 ? `${listId}-opt-${activeIndex}` : undefined,
  }

  const panel = openPanel ? (
    <AssetSearchHelp
      context={context}
      listId={listId}
      activeIndex={activeIndex}
      onPick={pickSuggestion}
      onHover={(index) => setNav(index)}
      onClose={closePanel}
    />
  ) : null

  return { panel, inputAria, handleChange, handleFocus, handleBlur, handleKeyDown }
}

// ---------------------------------------------------------------------------
// 动态筛选标签：可移除，点击 × 后把重建好的查询串交给 onRemove（页面负责应用）
// ---------------------------------------------------------------------------

interface QueryTagProps {
  tag: AssetQueryTagView
  tone: 'applied' | 'preview'
  onRemove: (nextQuery: string) => void
}

function QueryTag({ tag, tone, onRemove }: QueryTagProps) {
  const handleClose = (e: ReactMouseEvent<HTMLElement>) => {
    // 阻止 antd Tag 自己隐藏（真正的移除由上层根据新查询串重建列表决定）
    e.preventDefault()
    e.stopPropagation()
    if (tag.nextQ !== null) onRemove(tag.nextQ)
  }
  const attention = tag.kind === 'warning' || tag.kind === 'error'
  return (
    <Tooltip title={<span className="block max-w-xs whitespace-pre-line break-words text-xs">{tag.tooltip}</span>}>
      <Tag
        className={`max-w-[300px] truncate align-middle text-xs leading-5 ${TAG_TONE[tag.kind]} ${
          tone === 'preview' ? 'opacity-80' : ''
        }`}
        closable={tag.closable}
        closeIcon={<X className="h-3 w-3" role="img" aria-label={`移除条件：${tag.label}`} />}
        onClose={handleClose}
      >
        {attention && <AlertTriangle className="mr-1 inline h-3 w-3 align-[-1px]" aria-hidden="true" />}
        {tag.label}
      </Tag>
    </Tooltip>
  )
}

export interface AssetQueryTagsProps {
  query: string
  label: string
  tone?: 'applied' | 'preview'
  maxVisible?: number
  onRemove: (nextQuery: string) => void
  className?: string
}

export function AssetQueryTags({ query, label, tone = 'applied', maxVisible = 10, onRemove, className }: AssetQueryTagsProps) {
  const [expanded, setExpanded] = useState(false)
  const view = useMemo(() => buildQueryTagViews(query, tone), [query, tone])

  useEffect(() => {
    setExpanded(false)
  }, [query])

  if (view.tags.length === 0) return null
  const visible = expanded ? view.tags : view.tags.slice(0, maxVisible)
  const hiddenCount = view.tags.length - visible.length
  const overLimit = view.tags.length > maxVisible

  return (
    <div
      className={`flex flex-wrap items-center gap-1.5 ${className ?? ''}`}
      role="group"
      aria-label={`${label}：${view.tags.length} 个条件标签`}
      title="点击标签上的 × 移除该条件并重新应用查询；悬停可查看字段说明与操作符语义"
    >
      <span className="text-[11px] text-muted-foreground">
        {label}
        <span className="ml-1 rounded bg-muted px-1 text-[10px]">{view.tags.length}</span>
      </span>
      {visible.map((tag) => (
        <QueryTag key={tag.id} tag={tag} tone={tone} onRemove={onRemove} />
      ))}
      {overLimit && (
        <button
          type="button"
          className="rounded border px-1.5 py-0.5 text-[11px] text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
          aria-label={expanded ? '收起多余的条件标签' : `展开其余 ${hiddenCount} 个条件标签`}
          aria-expanded={expanded}
          onClick={() => setExpanded((v) => !v)}
        >
          {expanded ? '收起' : `+${hiddenCount} 更多`}
        </button>
      )}
    </div>
  )
}

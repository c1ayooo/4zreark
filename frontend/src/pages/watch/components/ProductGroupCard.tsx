import { useState } from 'react'
import { Checkbox } from 'antd'
import { Copy, Crosshair, Pencil, Trash2 } from 'lucide-react'
import { Tag } from '@/components/intel'
import { cn } from '@/lib/utils'

// 关注产品分组卡（docs/UI-DESIGN.md §5.15，原型 P07）：两列等宽网格的单元。
// 首行＝名称 + 路径标签 + 内置/核心；右侧＝启用复选框 + 编辑（仅自定义组）+ 复制为自定义；
// 元信息行＝「N 个内置词 ·」+「已命中库内 N 条漏洞」（warn 粗体，带准星）；
// 词条芯片默认显示 10 个，其余进「展开全部」。

export interface ProductGroupCardWord {
  word: string
  word_type?: string
}

interface ProductGroupCardProps {
  name: string
  pathLabel?: string
  /** true＝内置组（Tag「内置」＋可选「核心」）；false＝我的自定义组（Tag「自定义」） */
  builtin?: boolean
  core?: boolean
  words: (string | ProductGroupCardWord)[]
  enabled: boolean
  hitCount?: number
  busy?: boolean
  onToggle: (enabled: boolean) => void
  /** 编辑词条（仅自定义组显示）；不传则不显示按钮 */
  onEdit?: () => void
  /** 复制为自定义（内置组）；不传则不显示按钮 */
  onCopy?: () => void
  /** 删除（自定义组）；不传则不显示按钮 */
  onDelete?: () => void
  className?: string
}

const CHIP_LIMIT = 10

/** 词条芯片（§5.15：底 #1D1D1D → 令牌 s3、圆角 6、高 26、字 ink.3） */
function WordChips({ words }: { words: string[] }) {
  const [expanded, setExpanded] = useState(false)
  const visible = expanded ? words : words.slice(0, CHIP_LIMIT)
  const rest = words.length - visible.length
  return (
    <div className="mt-2 flex flex-wrap gap-1.5">
      {visible.map((w) => (
        <span
          key={w}
          title={w}
          className="inline-flex h-[26px] max-w-full items-center rounded-chip bg-s3 px-2 text-xs leading-none text-ink-3"
        >
          <span className="truncate font-mono">{w}</span>
        </span>
      ))}
      {!expanded && rest > 0 && (
        <button
          type="button"
          onClick={() => setExpanded(true)}
          className="inline-flex h-[26px] items-center rounded-chip px-2 text-xs text-ink-4 transition-colors hover:bg-s4 hover:text-ink-2"
        >
          +{rest} 展开全部
        </button>
      )}
      {expanded && words.length > CHIP_LIMIT && (
        <button
          type="button"
          onClick={() => setExpanded(false)}
          className="inline-flex h-[26px] items-center rounded-chip px-2 text-xs text-ink-4 transition-colors hover:bg-s4 hover:text-ink-2"
        >
          收起
        </button>
      )}
    </div>
  )
}

export default function ProductGroupCard({
  name,
  pathLabel,
  builtin = false,
  core = false,
  words,
  enabled,
  hitCount = 0,
  busy,
  onToggle,
  onEdit,
  onCopy,
  onDelete,
  className,
}: ProductGroupCardProps) {
  const normalized = words.map((w) => (typeof w === 'string' ? w : w.word))
  return (
    <div
      className={cn(
        'flex flex-col rounded-card border border-line bg-s1 p-4 transition-opacity',
        busy && 'opacity-60',
        className
      )}
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-1.5">
          <h4 className="truncate text-sm font-semibold text-ink-1" title={name}>
            {name}
          </h4>
          {pathLabel && (
            <span className="inline-flex h-5 shrink-0 items-center rounded-chip bg-s4 px-1.5 text-[11px] leading-none text-ink-4">
              {pathLabel}
            </span>
          )}
          <Tag tone={builtin ? 'neutral' : 'blue'}>{builtin ? '内置' : '自定义'}</Tag>
          {core && builtin && <Tag tone="core">核心</Tag>}
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <Checkbox
            checked={enabled}
            disabled={busy}
            onChange={(e) => onToggle(e.target.checked)}
            className="[&_.ant-checkbox-inner]:!border-line-strong"
          >
            <span className="text-xs text-ink-3">启用</span>
          </Checkbox>
          {onEdit && (
            <button
              type="button"
              onClick={onEdit}
              disabled={busy}
              className="inline-flex h-7 items-center gap-1 rounded-ctl border border-line bg-s1 px-2 text-xs text-ink-3 transition-colors hover:bg-s2 disabled:cursor-not-allowed disabled:opacity-60"
            >
              <Pencil className="h-3.5 w-3.5" />
              编辑
            </button>
          )}
          {onCopy && (
            <button
              type="button"
              onClick={onCopy}
              disabled={busy}
              className="inline-flex h-7 items-center gap-1 rounded-ctl border border-line bg-s1 px-2 text-xs text-ink-3 transition-colors hover:bg-s2 disabled:cursor-not-allowed disabled:opacity-60"
            >
              <Copy className="h-3.5 w-3.5" />
              复制为自定义
            </button>
          )}
          {onDelete && (
            <button
              type="button"
              onClick={onDelete}
              disabled={busy}
              aria-label={`删除 ${name}`}
              className="inline-flex h-7 items-center gap-1 rounded-ctl border border-poison bg-s1 px-2 text-xs text-poison-text transition-colors hover:bg-poison-bg disabled:cursor-not-allowed disabled:opacity-60"
            >
              <Trash2 className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      </div>
      <div className="mt-1.5 flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-xs">
        <span className="text-ink-5">
          {normalized.length} 个{builtin ? '内置' : ''}词
        </span>
        {hitCount > 0 && (
          <>
            <span className="text-ink-6" aria-hidden>
              ·
            </span>
            <span className="inline-flex items-center gap-1 font-semibold text-warn-text">
              <Crosshair className="h-3 w-3 text-warn-icon" aria-hidden />
              已命中库内 {hitCount} 条漏洞
            </span>
          </>
        )}
      </div>
      {normalized.length > 0 && <WordChips words={normalized} />}
    </div>
  )
}

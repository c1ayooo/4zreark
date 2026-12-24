import { useState } from 'react'
import { FileCode } from 'lucide-react'
import { cn } from '@/lib/utils'
import GradeBadge from './GradeBadge'

// 归档文件芯片条（UI-DESIGN §5.11 FileChipBar）：横向换行的文件芯片，
// 每枚＝文件图标 + 等宽路径 + GradeBadge；选中态反色（底 #E5E5E5）；
// 超出 maxVisible 折叠成「展开其余 N 个」。

export interface ArchiveFileItem {
  /** 等宽路径（如 check/poc.py） */
  path: string
  score?: number | string
  grade?: string
}

interface FileChipBarProps {
  files: ArchiveFileItem[]
  selected?: string
  onSelect?: (path: string) => void
  /** 默认可见数量，超出折叠 */
  maxVisible?: number
  className?: string
}

export default function FileChipBar({
  files,
  selected,
  onSelect,
  maxVisible = 8,
  className,
}: FileChipBarProps) {
  const [expanded, setExpanded] = useState(false)
  const visible = expanded ? files : files.slice(0, maxVisible)
  const hiddenCount = files.length - visible.length

  return (
    <div className={cn('flex flex-wrap items-center gap-2', className)}>
      {visible.map((file) => {
        const active = file.path === selected
        return (
          <button
            key={file.path}
            type="button"
            title={file.path}
            onClick={() => onSelect?.(file.path)}
            className={cn(
              'inline-flex h-7 max-w-full items-center gap-1.5 rounded-chip border px-2 font-mono text-xs leading-none transition-colors',
              active
                ? 'border-transparent bg-inverse text-inverse-fg'
                : 'border-line bg-s1 text-ink-3 hover:bg-s2'
            )}
          >
            <FileCode className="h-3.5 w-3.5 shrink-0 opacity-70" />
            <span className="truncate">{file.path}</span>
            <GradeBadge score={file.score} grade={file.grade} className={active ? 'text-inverse-fg/70' : undefined} />
          </button>
        )
      })}
      {hiddenCount > 0 && (
        <button
          type="button"
          onClick={() => setExpanded(true)}
          className="inline-flex h-7 items-center rounded-chip px-2 text-xs text-ink-4 transition-colors hover:bg-s4"
        >
          展开其余 {hiddenCount} 个
        </button>
      )}
    </div>
  )
}

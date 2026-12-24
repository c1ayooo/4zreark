import { useState } from 'react'
import { Check, Copy, Terminal } from 'lucide-react'
import { cn } from '@/lib/utils'
import { copyText } from './types'

// 命令条（UI-DESIGN §5.12 CommandBar）：代码区底部，底 surface.2、上边 1px line.soft；
// 左＝⌁ 图标 + 命令（等宽；目标固定用 https://target.example 占位，平台不发包，§9）；
// 右＝「复制命令」次按钮。

interface CommandBarProps {
  command: string
  /** 覆盖默认复制行为（如变量代入后再复制，§6.3.2） */
  onCopy?: (command: string) => void
  className?: string
}

export default function CommandBar({ command, onCopy, className }: CommandBarProps) {
  const [copied, setCopied] = useState(false)

  const handleCopy = async () => {
    if (onCopy) {
      onCopy(command)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1500)
      return
    }
    if (await copyText(command)) {
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1500)
    }
  }

  return (
    <div
      className={cn(
        'flex items-center justify-between gap-3 border-t border-line-soft bg-s2 px-3 py-2',
        className
      )}
    >
      <div className="flex min-w-0 items-center gap-2">
        <Terminal className="h-3.5 w-3.5 shrink-0 text-ink-4" />
        <code className="truncate font-mono text-xs text-ink-3" title={command}>
          {command}
        </code>
      </div>
      <button
        type="button"
        onClick={handleCopy}
        className="inline-flex h-7 shrink-0 items-center gap-1 rounded-ctl border border-line bg-s1 px-2 text-xs text-ink-3 transition-colors hover:bg-s4"
      >
        {copied ? <Check className="h-3.5 w-3.5 text-ok" /> : <Copy className="h-3.5 w-3.5" />}
        {copied ? '已复制' : '复制命令'}
      </button>
    </div>
  )
}

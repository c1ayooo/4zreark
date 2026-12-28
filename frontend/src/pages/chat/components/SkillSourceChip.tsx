import { useState } from 'react'
import { ChevronDown, Sparkles, Wand2 } from 'lucide-react'
import { IdChip } from '@/components/intel'
import {
  SKILL_SOURCE_LABELS,
  splitMatchedSignals,
  type SkillAutoPick,
} from '@/components/settings/skillSignals'
import { cn } from '@/lib/utils'

/**
 * 技能「选中原因」芯片（UI-DESIGN §6.23，对话模块方案 §2.5 三来源）：
 *   - signal：已按内容选用——点开列出命中的词信号 / 路径信号（「为什么选它」一眼可见）；
 *   - intent：AI 按意图加载——load_skill 工具按对话意图加载，仅本轮生效，无信号可展开；
 *   - explicit（手动指定 / 会话绑定）不出芯片，由调用方保证传入的是 signal / intent。
 * 实时流（输入区上方）与落库回放（消息流内）共用本组件。
 */
export default function SkillSourceChip({
  pick,
  skill,
  className,
}: {
  pick: SkillAutoPick
  /** 该技能的信号声明，用来把命中项分到词信号 / 路径信号 */
  skill?: { signals?: string[]; path_signals?: string[] } | null
  className?: string
}) {
  const [expanded, setExpanded] = useState(false)
  const isIntent = pick.source === 'intent'
  const label = SKILL_SOURCE_LABELS[pick.source]
  const expandable = !isIntent && pick.matched.length > 0
  const groups = expandable
    ? splitMatchedSignals(pick.matched, skill?.signals, skill?.path_signals)
    : { words: [], paths: [] }

  const headClass = 'flex w-full items-center gap-1.5 px-2 py-1 text-left text-[11px] text-info'
  const head = (
    <>
      {isIntent ? (
        <Wand2 size={11} className="shrink-0" />
      ) : (
        <Sparkles size={11} className="shrink-0" />
      )}
      <span className="truncate">
        {label} · {pick.name} {pick.version}
      </span>
      {isIntent ? (
        <span className="shrink-0 text-ink-4">仅本轮生效</span>
      ) : (
        expandable && (
          <>
            <span className="shrink-0 font-mono text-ink-4">命中 {pick.matched.length}</span>
            <ChevronDown
              size={11}
              className={cn(
                'ml-auto shrink-0 transition-transform motion-reduce:transition-none',
                expanded && 'rotate-180',
              )}
            />
          </>
        )
      )}
    </>
  )

  return (
    <div className={cn('overflow-hidden rounded-ctl border border-info-border bg-info-bg', className)}>
      {expandable ? (
        <button
          type="button"
          aria-expanded={expanded}
          onClick={() => setExpanded((v) => !v)}
          className={headClass}
        >
          {head}
        </button>
      ) : (
        <div className={headClass}>{head}</div>
      )}
      {expanded && (
        <div className="space-y-1.5 border-t border-info-border px-2 py-1.5">
          {groups.words.length > 0 && <SignalGroup label="词信号" items={groups.words} />}
          {groups.paths.length > 0 && <SignalGroup label="路径信号" items={groups.paths} />}
        </div>
      )}
      {expanded && isIntent && (
        <div className="border-t border-info-border px-2 py-1.5 text-[11px] text-ink-3">
          AI 判断本轮问题需要这份审计技能，经 load_skill 工具按意图加载；不改会话绑定，
          下一次对话按需重新选择。
        </div>
      )}
    </div>
  )
}

function SignalGroup({ label, items }: { label: string; items: string[] }) {
  return (
    <div className="flex flex-wrap items-center gap-1">
      <span className="mr-0.5 text-[11px] text-ink-4">{label}</span>
      {items.map((s) => (
        <IdChip key={s} value={s} className="border-line-strong" />
      ))}
    </div>
  )
}

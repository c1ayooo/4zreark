import { useMemo, useState } from 'react'
import { ChevronDown, Loader2, ShieldAlert, Wrench } from 'lucide-react'
import { CodeViewer } from '@/components/intel'
import type { ToolCallItem } from '@/api/chat'
import { cn } from '@/lib/utils'
import { displayToolName } from '@/lib/toolNames'
import ConfirmCard, { useToolCallReceipt } from './ConfirmCard'
import { extractObjectRefs, ObjectChipGroup } from './ObjectChip'

/**
 * 工具调用卡片（对话模块方案 §2.12）：本轮 / 历史消息里的工具调用按模块分组
 * （信息收集 / 代码审计 / 威胁情报 / 助手——与后端入口目录的分组一致），模块组
 * 可展开收起；单条调用可展开参数与结果 JSON（CodeViewer 按文本渲染，§9 硬规则）。
 * 结果里的平台对象编号渲染成对象芯片，点击跳详情页。
 * 实时流（store.chat 的 tools）与落库 events 回放（toolCallItemsFromEvents）共用。
 */

/** 模块组顺序与入口目录一致 */
const MODULE_ORDER = ['信息收集', '代码审计', '威胁情报', '助手']

interface ToolCallGroupsProps {
  items: ToolCallItem[]
  /** 默认展开含「执行中」调用的模块组（流式进行时一眼看到在调什么工具） */
  className?: string
}

export default function ToolCallGroups({ items, className }: ToolCallGroupsProps) {
  const groups = useMemo(() => {
    const byModule = new Map<string, ToolCallItem[]>()
    for (const item of items) {
      const list = byModule.get(item.module) ?? []
      list.push(item)
      byModule.set(item.module, list)
    }
    return [...byModule.entries()]
      .sort(
        (a, b) =>
          MODULE_ORDER.indexOf(a[0]) - MODULE_ORDER.indexOf(b[0]) || a[0].localeCompare(b[0]),
      )
      .map(([module, list]) => ({
        module,
        list,
        running: list.some((t) => !t.done),
        /** 有待确认的写操作时组头提醒（确认卡在组内，收起时也要一眼可见） */
        pending: list.some((t) => t.done && t.status === 'pending_confirm'),
      }))
  }, [items])

  // 初始展开：含执行中调用或待确认写操作的模块组（确认卡不用找就能看到）；之后由用户手动收展
  const [openSet, setOpenSet] = useState<Set<string>>(
    () => new Set(groups.filter((g) => g.running || g.pending).map((g) => g.module)),
  )

  if (items.length === 0) return null

  const toggle = (module: string) =>
    setOpenSet((prev) => {
      const next = new Set(prev)
      if (next.has(module)) next.delete(module)
      else next.add(module)
      return next
    })

  return (
    <div className={cn('space-y-1.5', className)}>
      {groups.map((g) => {
        const open = openSet.has(g.module)
        return (
          <div key={g.module} className="overflow-hidden rounded-ctl border border-border bg-muted/30">
            <button
              type="button"
              aria-expanded={open}
              onClick={() => toggle(g.module)}
              className="flex w-full items-center gap-1.5 px-2 py-1 text-left text-[11px] text-ink-2 hover:bg-s4/50"
            >
              <Wrench size={11} className="shrink-0 text-ink-4" />
              <span className="shrink-0 font-medium">{g.module}</span>
              <span className="font-mono text-ink-4">{g.list.length} 次调用</span>
              {g.running && (
                <span className="flex items-center gap-1 text-info">
                  <Loader2 size={10} className="animate-spin" /> 执行中
                </span>
              )}
              {g.pending && (
                <span className="flex items-center gap-1 text-warn-text">
                  <ShieldAlert size={10} className="shrink-0" /> 待确认
                </span>
              )}
              <ChevronDown
                size={11}
                className={cn(
                  'ml-auto shrink-0 text-ink-4 transition-transform motion-reduce:transition-none',
                  open && 'rotate-180',
                )}
              />
            </button>
            {open && (
              <div className="space-y-1 border-t border-border px-2 py-1.5">
                {g.list.map((t) => (
                  <ToolCallRow key={t.callId} item={t} />
                ))}
              </div>
            )}
          </div>
        )
      })}
    </div>
  )
}

/** 单条工具调用：状态 Tag（三色）＋ 工具名 ＋ 耗时 ＋ 对象芯片 ＋ 可展开参数/结果 */
function ToolCallRow({ item }: { item: ToolCallItem }) {
  const [open, setOpen] = useState(false)
  // 确认流的回执：确认 / 拒绝落库后（回执消息已在会话里），历史消息中遗留的
  // pending_confirm 卡就地渲染成终态——状态 Tag 与确认卡一起翻，刷新可回放
  const receipt = useToolCallReceipt(item.callId)
  const displayStatus =
    item.status === 'pending_confirm' && receipt ? receipt.status : item.status
  const refs = useMemo(
    () => extractObjectRefs([item.argsText, item.resultText]),
    [item.argsText, item.resultText],
  )
  const detail = (
    <div className="space-y-1.5">
      {item.argsText && (
        <CodeViewer filename={`参数 · ${displayToolName(item.tool)}`} language="json" code={item.argsText} maxHeight={220} lineNumbers={false} />
      )}
      {item.resultText && (
        <CodeViewer filename={`结果 · ${displayToolName(item.tool)}`} language="json" code={item.resultText} maxHeight={260} lineNumbers={false} />
      )}
      {item.error && (
        <p className="break-all rounded-md bg-poison-bg/30 px-2 py-1 text-[11px] text-poison-text">
          {item.error}
        </p>
      )}
    </div>
  )

  return (
    <div className="rounded-md border border-border/70 bg-background/60">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        className="flex w-full flex-wrap items-center gap-1.5 px-2 py-1 text-left hover:bg-s4/40"
      >
        <StatusTag status={displayStatus} done={item.done} />
        <span className="font-mono text-[11px] text-ink-2">{displayToolName(item.tool)}</span>
        {item.durationMs > 0 && (
          <span className="font-mono text-[10px] text-ink-4">{(item.durationMs / 1000).toFixed(1)}s</span>
        )}
        <ChevronDown
          size={11}
          className={cn(
            'ml-auto shrink-0 text-ink-4 transition-transform motion-reduce:transition-none',
            open && 'rotate-180',
          )}
        />
      </button>
      {/* 对象芯片放头行外，避免撑破头行高度 */}
      <div className="px-2 pb-1">
        <ObjectChipGroup refs={refs} />
      </div>
      {open && <div className="px-2 pb-2">{detail}</div>}
      {item.status === 'pending_confirm' && (
        <div className="px-2 pb-2">
          <ConfirmCard item={item} receipt={receipt} />
        </div>
      )}
    </div>
  )
}

function StatusTag({ status, done }: { status: ToolCallItem['status']; done: boolean }) {
  // 三色基准抄技能调用记录（SkillsPage）：完成=emerald / 运行中=sky / 失败=red；
  // 确认流的两个状态另配：待确认=warn、已拒绝=ink
  if (!done) {
    return (
      <span className="inline-flex items-center gap-1 rounded-sm bg-sky-600 px-1 py-px text-[10px] text-white">
        <Loader2 size={9} className="animate-spin" /> 运行中
      </span>
    )
  }
  switch (status) {
    case 'ok':
      return <span className="rounded-sm bg-emerald-600 px-1 py-px text-[10px] text-white">完成</span>
    case 'error':
      return <span className="rounded-sm bg-red-600 px-1 py-px text-[10px] text-white">失败</span>
    case 'executing': // 确认认领后的服务端执行瞬态：与 running 同观感
      return <span className="rounded-sm bg-sky-600 px-1 py-px text-[10px] text-white">执行中</span>
    case 'pending_confirm':
      return <span className="rounded-sm bg-warn px-1 py-px text-[10px] text-ink-1">待确认</span>
    case 'denied':
      return <span className="rounded-sm bg-s4 px-1 py-px text-[10px] text-ink-3">已拒绝</span>
    default:
      return <span className="rounded-sm bg-s4 px-1 py-px text-[10px] text-ink-3">运行中</span>
  }
}

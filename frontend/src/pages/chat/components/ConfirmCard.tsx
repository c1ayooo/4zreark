import { useParams } from 'react-router-dom'
import { useQueryClient } from '@tanstack/react-query'
import { Button } from 'antd'
import { CheckCircle2, Loader2, ShieldAlert, Wrench, XCircle } from 'lucide-react'
import {
  chatApi,
  findToolCallReceipt,
  prettyJSON,
  type ChatMsg,
  type ToolCallItem,
  type ToolConfirmAction,
  type ToolResultPayload,
} from '@/api/chat'
import { getErrorMessage } from '@/lib/errors'
import { displayToolName } from '@/lib/toolNames'
import { useConfirm } from '@/components/common/confirm-provider'
import { useToast } from '@/components/ui/use-toast'
import { useChatStore } from '@/store/chat'

/**
 * 写操作确认卡（对话模块方案 §2.11）。
 *
 * 写工具 / 受控工具（request_intel_analysis）在写操作闸门开启后被调用时不执行：
 * 台账行落 status='pending_confirm'，模型收到「已转为待确认」文本收尾本轮，消息流里
 * 渲染本卡。用户在这里二选一：
 *   - 确认 ⇒ POST /api/chat/conversations/:id/tools/:callId/confirm —— 服务端重新
 *     复核 scope / 总闸 / 独立开关 / 项目边界后按台账 args 原样执行（端点不接受任何
 *     新参数，防确认请求注入改写目标），结果作为一条 assistant 工具回执消息落库；
 *   - 拒绝 ⇒ 同构 deny 端点，台账行记 denied、原因随回执落库（方案 §2.11「拒绝同理
 *     记 denied」）。
 *
 * 两个动作都先过统一确认框（useConfirm），结果提示走统一 toast；确认成功后重取
 * 消息流（回执消息回填）并把本轮草稿里的卡就地转终态；已裁决的卡刷新后经
 * useToolCallReceipt（在落库 events 里找回执）渲染成只读终态，不会再出现点了
 * 必被服务端 400 拒掉的旧按钮。
 */

/** 会话详情查询缓存里的消息形状（ChatPage 的 queryKey 口径） */
type ConvDetailCache = { messages?: ChatMsg[] }

/**
 * 在会话详情缓存里找某次调用的确认回执（终态 tool.result）。原始消息自己的
 * tool.result 恒为 pending_confirm（非终态），不会误匹配；配合 ChatPage 的
 * invalidateQueries，确认 / 拒绝落库后本组件随消息流重取自动刷新为终态。
 */
export function useToolCallReceipt(callId: string): ToolResultPayload | null {
  const { id: convId } = useParams<{ id: string }>()
  const qc = useQueryClient()
  if (!convId) return null
  const cached = qc.getQueryData<ConvDetailCache>(['chat', 'conversation', convId])
  return findToolCallReceipt(cached?.messages, callId)
}

/**
 * 常见写工具 / 受控工具的影响说明（前端文案，帮用户看懂「点了会发生什么」；
 * 权威校验在服务端 confirm 复核）。发包类 / 删除类单列，其余落到通用句。
 */
function impactOfTool(tool: string): string {
  if (tool === 'request_intel_analysis') {
    return '将触发一次 AI 漏洞研判：调用大模型生成结构化报告并落库，费用按「情报研判」用途另账记录，不占用对话额度。'
  }
  if (
    /^(scan_|rescan_|crawl_|probe_|recheck_|rebuild_relations|start_task|resume_task|retry_task|verify_asset|enterprise_discover|sentinel_collect_repo|sentinel_request_repro|sentinel_verify_poc|sentinel_judge_commit|sentinel_generate_nuclei)/.test(
      tool,
    )
  ) {
    return '该操作会创建或触发平台任务，部分工具会发起对外探测（发包）：只在资产组的种子授权范围内执行，发包类能力另受独立开关约束。'
  }
  if (/^(delete_|cancel_|toggle_poc)/.test(tool)) {
    return '该操作会删除或停用平台数据，执行后不可自动撤销，请核对参数。'
  }
  return '该操作会修改平台数据，执行前请核对参数。'
}

/** 非 2xx 错误的状态码判别：拦截器把非 2xx reject 成响应体 {code,message}（无
 * .response），与 lib/errors.isConflictError 同一款双探写法 */
function errStatus(e: unknown): number {
  const err = e as { code?: unknown; response?: { status?: unknown } } | null
  if (err?.code === 403 || err?.response?.status === 403) return 403
  if (err?.code === 404 || err?.response?.status === 404) return 404
  return 0
}

export default function ConfirmCard({
  item,
  receipt,
}: {
  item: ToolCallItem
  /** 已裁决回执（ToolCallCard 里经 useToolCallReceipt 算好传入；不传则自查） */
  receipt?: ToolResultPayload | null
}) {
  const { id: convId } = useParams<{ id: string }>()
  const fallback = useToolCallReceipt(item.callId)
  const resolved = receipt !== undefined ? receipt : fallback
  const busy = useChatStore((s) =>
    convId ? s.convs[convId]?.confirmBusy?.[item.callId] : undefined,
  )
  const confirm = useConfirm()
  const { toast } = useToast()
  const qc = useQueryClient()

  const argsSummary = item.argsText.replace(/\s+/g, ' ').trim().slice(0, 260)
  const busyConfirm = busy === 'confirm'
  const busyDeny = busy === 'deny'

  const act = async (action: ToolConfirmAction) => {
    if (!convId || busy) return
    const ok = await confirm(
      action === 'confirm'
        ? {
            title: `确认执行 ${displayToolName(item.tool)}？`,
            description:
              '服务端将按卡片中的参数原样执行；执行前会再次校验开关、权限与项目边界，未通过则记为「已拒绝」。',
            confirmText: '确认执行',
          }
        : {
            title: `拒绝执行 ${displayToolName(item.tool)}？`,
            description: '拒绝后该调用不再执行，记录为「已拒绝」，结果会追加到对话里。',
            confirmText: '拒绝',
            destructive: true,
          },
    )
    if (!ok) return
    useChatStore.getState().setToolBusy(convId, item.callId, action)
    try {
      const row =
        action === 'confirm'
          ? await chatApi.confirmToolCall(convId, item.callId)
          : await chatApi.denyToolCall(convId, item.callId)
      // 回执消息已由服务端落库：重取消息流把它显示出来（「确认后结果回填消息流」）
      qc.invalidateQueries({ queryKey: ['chat', 'conversation', convId] })
      // 本轮草稿里的待确认卡就地转终态（服务端落库确认前一直显示）
      const status = row?.status ?? (action === 'deny' ? 'denied' : 'ok')
      useChatStore.getState().patchTool(convId, item.callId, {
        status,
        resultText: row?.result_text ?? '',
        error: row?.error ?? '',
        durationMs: row?.duration_ms ?? 0,
        done: true,
      })
      if (action === 'deny') {
        toast({ title: '已拒绝', description: `${displayToolName(item.tool)} 不会执行，记录已保存到对话` })
      } else if (status === 'error') {
        toast({
          title: '执行失败',
          description: row?.error || '工具执行返回错误，详情见对话回执',
          variant: 'destructive',
        })
      } else {
        toast({ title: '已执行', description: `${displayToolName(item.tool)} 完成，结果已回填对话` })
      }
    } catch (e) {
      // 403＝服务端复核被拒（开关已关 / 无 scope / 项目边界不过）：行已记 denied、
      // 回执已落库，本地同样转终态并重取；404＝行不存在或跨用户，重取对齐；
      // 其余（网络 / 400 状态不对）保持待确认，可重试。
      const st = errStatus(e)
      if (st === 403 || st === 404) {
        if (st === 403) {
          useChatStore.getState().patchTool(convId, item.callId, { status: 'denied', done: true })
        }
        qc.invalidateQueries({ queryKey: ['chat', 'conversation', convId] })
        toast({
          title: st === 403 ? '确认被拒绝' : '记录不存在',
          description: getErrorMessage(
            e,
            st === 403 ? '该操作未通过复核，已记录为已拒绝' : '该调用可能已执行、已拒绝或会话已删除',
          ),
          variant: 'destructive',
        })
      } else {
        toast({
          title: action === 'confirm' ? '确认执行失败' : '拒绝失败',
          description: getErrorMessage(e),
          variant: 'destructive',
        })
      }
    } finally {
      useChatStore.getState().setToolBusy(convId, item.callId, null)
    }
  }

  /* ---------------- 已裁决（刷新回放 / 回执已落库）：只读终态 ---------------- */
  if (resolved) {
    const denied = resolved.status === 'denied'
    const failed = resolved.status === 'error'
    return (
      <div
        className={`rounded-ctl border px-3 py-2 ${
          denied ? 'border-border bg-muted/40' : failed ? 'border-poison/50 bg-poison-bg/20' : 'border-ok-tag-border bg-ok-tag-bg/60'
        }`}
      >
        <div
          className={`flex items-center gap-1.5 text-[12px] font-medium ${
            denied ? 'text-ink-3' : failed ? 'text-poison-text' : 'text-ok-tag'
          }`}
        >
          {denied ? (
            <XCircle size={12} className="shrink-0" />
          ) : failed ? (
            <ShieldAlert size={12} className="shrink-0" />
          ) : (
            <CheckCircle2 size={12} className="shrink-0" />
          )}
          {denied ? '已拒绝' : failed ? '已确认执行 · 失败' : '已确认执行'} ·{' '}
          <span className="font-mono">{displayToolName(item.tool)}</span>
        </div>
        {argsSummary && (
          <p className="mt-1 break-all font-mono text-[10.5px] leading-relaxed text-ink-4">
            {argsSummary}
          </p>
        )}
        {(resolved.result || resolved.error) && (
          <pre className="mt-1.5 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-md bg-page px-2 py-1.5 font-mono text-[10.5px] leading-relaxed text-ink-3">
            {prettyJSON(denied && !resolved.result ? resolved.error : resolved.result) ||
              (denied && !resolved.result ? resolved.error : resolved.result)}
          </pre>
        )}
      </div>
    )
  }

  /* ---------------- 待确认：可确认 / 可拒绝 ---------------- */
  return (
    <div className="rounded-ctl border border-epss-border bg-epss-bg px-3 py-2">
      <div className="flex items-center gap-1.5 text-[12px] font-medium text-warn-text">
        <Wrench size={12} className="shrink-0" />
        写操作待确认 · {displayToolName(item.tool)}
      </div>
      {argsSummary && (
        <p className="mt-1 break-all font-mono text-[10.5px] leading-relaxed text-ink-4">
          {argsSummary}
        </p>
      )}
      <p className="mt-1 text-[11px] leading-relaxed text-ink-3">{impactOfTool(item.tool)}</p>
      <p className="mt-0.5 text-[10.5px] leading-relaxed text-ink-4">
        执行前服务端会再次校验写工具开关、角色权限与项目边界；确认与拒绝都会记录到对话
      </p>
      <div className="mt-2 flex items-center gap-1.5">
        <Button
          size="small"
          type="primary"
          disabled={!!busy || !convId}
          icon={busyConfirm ? <Loader2 size={12} className="animate-spin" /> : <CheckCircle2 size={12} />}
          onClick={() => void act('confirm')}
        >
          {busyConfirm ? '执行中…' : '确认执行'}
        </Button>
        <Button
          size="small"
          danger
          disabled={!!busy || !convId}
          icon={busyDeny ? <Loader2 size={12} className="animate-spin" /> : <XCircle size={12} />}
          onClick={() => void act('deny')}
        >
          {busyDeny ? '处理中…' : '拒绝'}
        </Button>
        {!convId && <span className="text-[10px] text-ink-4">会话定位中，暂时不可操作</span>}
      </div>
    </div>
  )
}

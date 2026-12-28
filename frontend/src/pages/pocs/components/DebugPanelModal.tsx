import { useEffect, useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { Button, Input, Modal, Tag } from 'antd'
import {
  pocApi,
  type NucleiDebugHit,
  type NucleiDebugResult,
  type POC,
} from '@/api/pocs'
import { useConfirm } from '@/components/common/confirm-provider'
import { useToast } from '@/components/ui/use-toast'
import { cn, getSeverityColor } from '@/lib/utils'
import { getErrorMessage } from '@/lib/errors'
import {
  parseTemplateErrors,
  scanRestrictedProtocols,
  type TemplateErrorItem,
} from '../restricted'

const severityLabels: Record<string, string> = {
  critical: '严重',
  high: '高危',
  medium: '中危',
  low: '低危',
  info: '信息',
}

/** 命中结果里的报文/证据块：一律文本渲染（AGENTS 硬规则 3，禁 dangerouslySetInnerHTML） */
function MessageBlock({ label, text }: { label: string; text: string }) {
  return (
    <div className="space-y-1">
      <p className="text-xs font-medium text-ink-4">{label}</p>
      <pre className="max-h-48 overflow-auto rounded-ctl border border-line-soft bg-page p-2.5 font-mono text-xs leading-5 whitespace-pre-wrap break-all text-ink-2">
        {text}
      </pre>
    </div>
  )
}

function HitCard({ hit }: { hit: NucleiDebugHit }) {
  return (
    <div className="space-y-2 rounded-card border border-line bg-s2 p-3">
      <div className="flex flex-wrap items-center gap-2">
        {hit.severity && (
          <Tag className={cn(getSeverityColor(hit.severity))}>
            {severityLabels[hit.severity.toLowerCase()] || hit.severity}
          </Tag>
        )}
        <span className="text-sm font-medium text-ink-1">{hit.name || hit.template_id}</span>
        {hit.matcher_name && (
          <span className="font-mono text-xs text-ink-4">匹配器 {hit.matcher_name}</span>
        )}
        {hit.matched_at && <span className="font-mono text-xs text-ink-5">{hit.matched_at}</span>}
      </div>
      {hit.extracted && hit.extracted.length > 0 && (
        <div className="space-y-1">
          <p className="text-xs font-medium text-ink-4">提取证据</p>
          <ul className="space-y-0.5">
            {hit.extracted.map((v, i) => (
              <li key={i} className="break-all font-mono text-xs text-ink-2">
                {v}
              </li>
            ))}
          </ul>
        </div>
      )}
      {hit.request && <MessageBlock label="实际请求" text={hit.request} />}
      {hit.response && <MessageBlock label="实际响应" text={hit.response} />}
    </div>
  )
}

/**
 * 在线调试面板（docs/UI-DESIGN.md §6.18）：单模板 × 单目标。
 * 调试是用户显式触发的真实探测（POST /api/nuclei/workbench/debug，走
 * internal/pocengine 隔离引擎＋元数据守卫＋禁扫黑名单＋连接级 SSRF 校验，
 * 30 秒墙钟）——执行前二次确认；结果三态（命中/未命中/失败），报文与证据
 * 全部按文本渲染。
 * 当前管住手段（如实记录，勿写错）：后端仅 task:write 权限＋目标守卫链；
 * §6.18 提案的默认关开关（pocs.debug_enabled）与操作日志尚未落地
 * （UI-DESIGN §6.18「纪律」条已登记）。前端仅对 operator+ 展示入口。
 */
export default function DebugPanelModal({
  poc,
  onClose,
}: {
  poc: POC | null
  onClose: () => void
}) {
  const confirm = useConfirm()
  const { toast } = useToast()
  const [target, setTarget] = useState('')
  const [result, setResult] = useState<NucleiDebugResult | null>(null)
  const [failures, setFailures] = useState<TemplateErrorItem[]>([])

  useEffect(() => {
    if (poc) {
      setTarget('')
      setResult(null)
      setFailures([])
    }
  }, [poc])

  const restricted = poc ? scanRestrictedProtocols(poc.content) : []
  const debugMutation = useMutation({
    mutationFn: () => pocApi.debugTemplate(poc?.content || '', target.trim()),
    onSuccess: (res) => {
      setFailures([])
      setResult(res.data ?? null)
    },
    onError: (err) => {
      setResult(null)
      setFailures(parseTemplateErrors(getErrorMessage(err, '调试失败')))
    },
  })

  const handleRun = async () => {
    const t = target.trim()
    if (!t) {
      toast({ title: '请输入调试目标', variant: 'destructive' })
      return
    }
    // 危险确认（§9.8）：将对目标发起真实探测，执行前必须显式确认
    const ok = await confirm({
      title: '将对目标发起真实探测',
      description: `将向 ${t} 发送「${poc?.name}」的探测请求，单次最长 30 秒，请确认目标在授权范围内`,
      confirmText: '执行调试',
    })
    if (ok) debugMutation.mutate()
  }

  const matched = result?.matched === true
  const notMatched = result ? !result.matched : false

  return (
    <Modal
      open={!!poc}
      title={poc ? `调试 · ${poc.name}` : '调试'}
      width={760}
      onCancel={onClose}
      footer={
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs text-ink-5">单目标单次执行，走隔离引擎，30 秒超时自动终止</span>
          <Button onClick={onClose}>关闭</Button>
        </div>
      }
    >
      <div className="space-y-4 py-2">
        {/* 已带受限协议的历史模板：可查看不可执行（§6.18） */}
        {restricted.length > 0 && (
          <div role="alert" className="rounded-card border border-poison bg-poison-bg/40 p-3 text-sm text-poison-text">
            该模板带受限协议（{restricted.map((h) => h.key).join('、')}），本平台不可执行，仅可查看
          </div>
        )}
        <div className="space-y-2">
          <label className="text-sm font-medium">调试目标</label>
          <div className="flex gap-2">
            <Input
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="仅调试一个目标：http://host:port/ 或 host:port"
              disabled={restricted.length > 0}
              onPressEnter={() => {
                void handleRun()
              }}
            />
            <Button
              type="primary"
              onClick={() => {
                void handleRun()
              }}
              loading={debugMutation.isPending}
              disabled={restricted.length > 0}
            >
              执行调试
            </Button>
          </div>
          <p className="text-xs text-ink-5">
            将对目标发起真实探测；目标会先过云元数据拦截、禁扫黑名单与内网地址检查
          </p>
        </div>

        {/* 结果区：命中 / 未命中 / 失败三态 ＋ 耗时（§6.18） */}
        {debugMutation.isPending && (
          <div className="rounded-card border border-line bg-s2 p-3 text-sm text-ink-3">
            执行中，最长 30 秒…
          </div>
        )}

        {failures.length > 0 && (
          <div role="alert" className="rounded-card border border-poison bg-poison-bg/40 p-3">
            <p className="text-sm font-medium text-poison-text">调试失败</p>
            <ul className="mt-1.5 space-y-0.5 text-sm text-poison-text">
              {failures.map((e, i) => (
                <li key={i} className="break-words">
                  {e.line && <span className="mr-1 font-mono text-xs">第 {e.line} 行</span>}
                  {e.text}
                </li>
              ))}
            </ul>
          </div>
        )}

        {result && (
          <div className="space-y-3">
            <div
              className={cn(
                'flex flex-wrap items-center gap-3 rounded-card border p-3',
                matched && 'border-ok-tag-border bg-ok-tag-bg/40',
                notMatched && 'border-line bg-s2',
                result.timed_out && 'border-epss-border bg-epss-bg/40',
              )}
            >
              {matched && (
                <span className="text-sm font-medium text-ok-tag">命中（{result.total} 条结果）</span>
              )}
              {notMatched && (
                <span className="text-sm font-medium text-ink-3">
                  未命中{result.total > 0 ? `（${result.total} 条结果）` : ''}
                </span>
              )}
              <span className="font-mono text-xs text-ink-4">耗时 {result.duration_ms} ms</span>
            </div>
            {result.timed_out && (
              <p className="text-sm text-warn-text">
                达到 30 秒墙钟上限被强制终止，结果可能不完整
              </p>
            )}
            {result.warnings && result.warnings.length > 0 && (
              <ul className="space-y-0.5 rounded-card border border-line bg-s2 p-3 text-sm text-warn-text">
                {result.warnings.map((w, i) => (
                  <li key={i} className="break-words">
                    {w}
                  </li>
                ))}
              </ul>
            )}
            {result.errors && result.errors.length > 0 && (
              <ul className="space-y-0.5 rounded-card border border-line bg-s2 p-3 text-sm text-poison-text">
                {result.errors.map((e, i) => (
                  <li key={i} className="break-words">
                    {e}
                  </li>
                ))}
              </ul>
            )}
            {result.results && result.results.length > 0 && (
              <div className="space-y-2">
                {result.results.map((hit, i) => (
                  <HitCard key={i} hit={hit} />
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </Modal>
  )
}

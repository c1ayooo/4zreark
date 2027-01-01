import { useEffect, useMemo, useRef, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Button, Input, Modal, Select } from 'antd'
import { pocApi, type POC } from '@/api/pocs'
import { useToast } from '@/components/ui/use-toast'
import { cn } from '@/lib/utils'
import { getErrorMessage } from '@/lib/errors'
import { AlertTriangle } from 'lucide-react'
import {
  parseTemplateErrors,
  scanRestrictedProtocols,
  RESTRICTED_PROTOCOLS,
  type TemplateErrorItem,
} from '../restricted'

// 等宽行高：行号栏与文本域共用同一高度，点击错误定位按此换算 scrollTop
const LINE_HEIGHT = 20

export interface TemplateEditorInitial {
  name: string
  type: string
  severity: string
  description: string
  content: string
  cveId: string
  tags: string[]
  author: string
  enabled: boolean
}

export const emptyTemplate: TemplateEditorInitial = {
  name: '',
  type: 'nuclei',
  severity: 'medium',
  description: '',
  content: '',
  cveId: '',
  tags: [],
  author: '',
  enabled: true,
}

/**
 * 模板编辑器弹层（docs/UI-DESIGN.md §6.18）：元信息字段沿用原新建表单，
 * 内容区为带行号的等宽 YAML 文本域。保存先过前端受限协议前置检查，
 * 再过 /api/nuclei/validate 后端校验（守卫＋语法＋必填），错误逐条列出，
 * 带行号的条目点击定位到文本域对应行——不落库是硬前提。
 * 安全判定以后端守卫为准，前端提示不承担安全职责。
 */
export default function TemplateEditorModal({
  open,
  editing,
  initial,
  onCancel,
  onSaved,
}: {
  open: boolean
  /** 非空＝编辑该 POC 源码；空＝新建 */
  editing: POC | null
  initial: TemplateEditorInitial
  onCancel: () => void
  onSaved: () => void
}) {
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const [form, setForm] = useState<TemplateEditorInitial>(initial)
  const [saveErrors, setSaveErrors] = useState<TemplateErrorItem[]>([])
  const [locatedLine, setLocatedLine] = useState<number | undefined>(undefined)
  // 校验是异步请求，按钮 loading 只盖住 mutation 阶段；busy 盖住前置校验阶段防重复提交
  const [busy, setBusy] = useState(false)
  const textareaRef = useRef<HTMLTextAreaElement>(null)
  const gutterRef = useRef<HTMLDivElement>(null)

  // 打开时按 initial 重置（新建默认 / 编辑回填 / 导入回填共用一个弹层）
  useEffect(() => {
    if (open) {
      setForm(initial)
      setSaveErrors([])
      setLocatedLine(undefined)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, editing?.id])

  const lineCount = useMemo(() => form.content.split('\n').length, [form.content])

  // 受限协议前置检查随输入实时刷新：导入回填与手敲都立即看到拦截原因
  const protocolHits = useMemo(() => scanRestrictedProtocols(form.content), [form.content])

  const patch = (p: Partial<TemplateEditorInitial>) => {
    setForm((f) => ({ ...f, ...p }))
    // 内容变了，旧校验错误不再指向同一位置，清掉重来
    if ('content' in p) {
      setSaveErrors([])
      setLocatedLine(undefined)
    }
  }

  /** 滚动文本域到指定行并短暂高亮行号（错误定位，UI-DESIGN §6.18 硬要求） */
  const locateLine = (line?: number) => {
    if (!line || !textareaRef.current) return
    setLocatedLine(line)
    textareaRef.current.scrollTop = (line - 1) * LINE_HEIGHT
    textareaRef.current.focus()
  }

  const saveMutation = useMutation({
    mutationFn: async () => {
      if (editing) {
        return pocApi.update(editing.id, {
          name: form.name,
          type: form.type,
          severity: form.severity,
          description: form.description,
          content: form.content,
          cveId: form.cveId || undefined,
          tags: form.tags,
          author: form.author,
          enabled: form.enabled,
        })
      }
      return pocApi.create({ ...form })
    },
    onSuccess: () => {
      toast({ title: editing ? '模板已更新' : '模板已创建' })
      queryClient.invalidateQueries({ queryKey: ['pocs'] })
      queryClient.invalidateQueries({ queryKey: ['poc-stats'] })
      onSaved()
    },
    onError: (err) => {
      // 创建/更新被后端守卫或解析漏斗拒绝：逐条列出（含受限协议拦截原因）
      setSaveErrors(parseTemplateErrors(getErrorMessage(err, '保存失败')))
    },
  })

  const handleSave = async () => {
    if (busy) return
    if (!form.name.trim() || !form.content.trim()) {
      toast({ title: '请填写名称和内容', variant: 'destructive' })
      return
    }
    setSaveErrors([])

    // ① 受限协议前置检查：命中即拒绝（提示条已在文本域上方实时展示）
    if (protocolHits.length > 0) {
      toast({ title: '模板含受限协议，已拦截保存', variant: 'destructive' })
      return
    }

    setBusy(true)
    try {
      // ② nuclei 模板保存前后端校验（守卫＋语法＋必填，只解析不入库）；
      //    xray/custom 内容不走该接口（nuclei 专属解析会误报）
      if (form.type === 'nuclei') {
        try {
          const res = await pocApi.validateTemplate(form.content)
          if (res.data && res.data.valid === false) {
            setSaveErrors(parseTemplateErrors(res.data.error || '模板校验未通过'))
            return
          }
        } catch (err) {
          setSaveErrors(parseTemplateErrors(getErrorMessage(err, '模板校验失败')))
          return
        }
      }

      saveMutation.mutate()
    } finally {
      setBusy(false)
    }
  }

  const title = editing ? `编辑源码 · ${editing.name}` : '新建模板'

  return (
    <Modal
      open={open}
      title={title}
      width={880}
      onCancel={onCancel}
      maskClosable={false}
      footer={
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs text-ink-5">保存前先过受限协议检查与模板校验，校验不通过不落库</span>
          <div className="flex gap-2">
            <Button onClick={onCancel}>取消</Button>
            <Button
              type="primary"
              onClick={handleSave}
              loading={busy || saveMutation.isPending}
            >
              保存
            </Button>
          </div>
        </div>
      }
    >
      <div className="space-y-4 py-2">
        <div className="grid grid-cols-2 gap-4">
          <div className="space-y-2">
            <label className="text-sm font-medium">名称 *</label>
            <Input
              value={form.name}
              onChange={(e) => patch({ name: e.target.value })}
              placeholder="模板名称（Neutron 模板 id 或可读名）"
            />
          </div>
          <div className="space-y-2">
            <label className="text-sm font-medium">类型</label>
            <Select
              className="w-full"
              value={form.type}
              onChange={(v) => patch({ type: v })}
              options={[
                { value: 'nuclei', label: 'Neutron' },
                { value: 'xray', label: 'Xray' },
                { value: 'custom', label: '自定义' },
              ]}
            />
          </div>
          <div className="space-y-2">
            <label className="text-sm font-medium">严重程度</label>
            <Select
              className="w-full"
              value={form.severity}
              onChange={(v) => patch({ severity: v })}
              options={[
                { value: 'critical', label: '严重' },
                { value: 'high', label: '高危' },
                { value: 'medium', label: '中危' },
                { value: 'low', label: '低危' },
                { value: 'info', label: '信息' },
              ]}
            />
          </div>
          <div className="space-y-2">
            <label className="text-sm font-medium">CVE ID</label>
            <Input
              value={form.cveId}
              onChange={(e) => patch({ cveId: e.target.value })}
              placeholder="CVE-XXXX-XXXX"
            />
          </div>
        </div>
        <div className="space-y-2">
          <label className="text-sm font-medium">描述</label>
          <Input
            value={form.description}
            onChange={(e) => patch({ description: e.target.value })}
            placeholder="模板描述"
          />
        </div>
        <div className="space-y-2">
          <label className="text-sm font-medium">标签（逗号分隔）</label>
          <Input
            value={form.tags.join(', ')}
            onChange={(e) =>
              patch({ tags: e.target.value.split(',').map((t) => t.trim()).filter(Boolean) })
            }
            placeholder="web, rce, sql"
          />
        </div>

        <div className="space-y-2">
          <label className="text-sm font-medium">模板 YAML *</label>
          {/* 受限协议拦截提示条（§6.18）：命中即拒绝保存，逐条列出协议＋原因＋行号 */}
          {protocolHits.length > 0 && (
            <div role="alert" className="rounded-card border border-poison bg-poison-bg/40 p-3">
              <p className="flex items-center gap-1.5 text-sm font-medium text-poison-text">
                <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden />
                模板声明了本平台不支持执行的协议，已拦截保存
              </p>
              <ul className="mt-1.5 space-y-0.5 text-sm text-poison-text">
                {protocolHits.map((h) => (
                  <li key={h.key}>
                    <button
                      type="button"
                      className="rounded-chip px-1 -mx-1 font-mono text-xs underline decoration-dotted underline-offset-2 hover:text-ink-1"
                      onClick={() => locateLine(h.line)}
                    >
                      {h.key}
                    </button>
                    <span className="mx-1">（{RESTRICTED_PROTOCOLS[h.key]}，第 {h.line} 行）</span>
                  </li>
                ))}
              </ul>
              <p className="mt-1.5 text-xs text-ink-4">
                该协议超出本平台执行边界（PoC 只走 neutron 进程内引擎），后端入库守卫会同样拒绝
              </p>
            </div>
          )}
          {/* 保存时后端校验错误：逐条列出（行号可点击定位），不允许只弹「校验失败」 */}
          {saveErrors.length > 0 && (
            <div role="alert" className="rounded-card border border-poison bg-poison-bg/40 p-3">
              <p className="flex items-center gap-1.5 text-sm font-medium text-poison-text">
                <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden />
                模板校验未通过，已阻止保存
              </p>
              <ul className="mt-1.5 space-y-0.5 text-sm text-poison-text">
                {saveErrors.map((e, i) => (
                  <li key={i} className="break-words">
                    {e.line ? (
                      <>
                        <span className="mr-1 font-mono text-xs">第 {e.line} 行</span>
                        <button
                          type="button"
                          className="rounded-chip px-1 -mx-1 text-left underline decoration-dotted underline-offset-2 hover:text-ink-1"
                          onClick={() => locateLine(e.line)}
                        >
                          {e.text}
                        </button>
                      </>
                    ) : (
                      e.text
                    )}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {/* 等宽 YAML 文本域＋行号栏：等宽、行号（§6.18）；长行横向滚动保证行号对位 */}
          <div className="flex h-[360px] overflow-hidden rounded-ctl border border-line bg-page font-mono text-[13px]">
            <div
              aria-hidden
              ref={gutterRef}
              className="w-12 shrink-0 overflow-hidden border-r border-line-soft bg-s2 text-right text-ink-6 select-none"
            >
              <div style={{ paddingTop: 8, paddingBottom: 8 }}>
                {Array.from({ length: lineCount }, (_, i) => (
                  <div
                    key={i}
                    className={cn(
                      'pr-2 leading-5 transition-colors',
                      locatedLine === i + 1 && 'bg-hl-markbg text-hl-mark',
                    )}
                  >
                    {i + 1}
                  </div>
                ))}
              </div>
            </div>
            <textarea
              ref={textareaRef}
              value={form.content}
              onChange={(e) => patch({ content: e.target.value })}
              onScroll={(e) => {
                if (gutterRef.current) {
                  gutterRef.current.scrollTop = e.currentTarget.scrollTop
                }
              }}
              spellCheck={false}
              wrap="off"
              placeholder="id: my-template&#10;info:&#10;  name: …&#10;  severity: medium&#10;http:&#10;  …"
              className="flex-1 resize-none overflow-auto bg-page px-3 py-2 leading-5 text-ink-1 outline-none placeholder:text-ink-6"
            />
          </div>
          <p className="text-xs text-ink-5">
            支持协议：http / network；code、headless、file、workflows 协议块保存与执行均被拦截
          </p>
        </div>
      </div>
    </Modal>
  )
}

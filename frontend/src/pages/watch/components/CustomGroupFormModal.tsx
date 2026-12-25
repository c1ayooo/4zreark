import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { AutoComplete, Button, Input, Modal, Switch } from 'antd'
import { watchApi, type UserWatchGroup, type WatchCustomGroupInput } from '@/api/watch'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'

// 新建 / 编辑自定义产品分组弹窗（docs/UI-DESIGN.md §6.4.1，原型 P07）：
// 内置库原本只有「复制为自定义」一条路，这里补上从零新建与事后编辑词条的入口。
// 词条按后端口径解析（watch_handler：每词 ≥2 字符且非纯数字，不合规词条被丢弃、
// 全部不合规报「自定义分组词条为空」）；编辑把原 enabled 回传，启停态由表单开关决定。

const NAME_MAX = 64

/** 按后端口径解析词条：换行 / 逗号 / 顿号 / 空白分隔，保留 ≥2 字符且非纯数字的词 */
export function parseWatchWords(raw: string): string[] {
  const seen = new Set<string>()
  const out: string[] = []
  for (const token of raw.split(/[\n,，、\s]+/)) {
    const w = token.trim()
    if (w.length < 2 || /^\d+$/.test(w) || seen.has(w)) continue
    seen.add(w)
    out.push(w)
  }
  return out
}

/** 原始输入里的词条总数（不含纯分隔符），用于提示「已忽略 N 个不合规」 */
function countTokens(raw: string): number {
  return raw
    .split(/[\n,，、\s]+/)
    .map((s) => s.trim())
    .filter(Boolean).length
}

interface CustomGroupFormModalProps {
  open: boolean
  /** 编辑目标（usr- 前缀自定义组）；null＝新建 */
  editing: UserWatchGroup | null
  /** 内置库分类名，做分类输入的自动补全建议（可自由输入） */
  categories?: string[]
  onClose: () => void
  /** 保存成功后的额外动作（父组件把分段切到「我的自定义产品」） */
  onSaved?: () => void
}

const labelCls = 'text-sm font-medium'

export default function CustomGroupFormModal({
  open,
  editing,
  categories = [],
  onClose,
  onSaved,
}: CustomGroupFormModalProps) {
  const { toast } = useToast()
  const queryClient = useQueryClient()

  const [name, setName] = useState('')
  const [category, setCategory] = useState('')
  const [pathLabel, setPathLabel] = useState('')
  const [wordsRaw, setWordsRaw] = useState('')
  const [enabled, setEnabled] = useState(true)

  // 打开时回填：新建给默认值；编辑带出原分组（词条每行一个）
  useEffect(() => {
    if (!open) return
    if (editing) {
      setName(editing.name)
      setCategory(editing.category ?? '')
      setPathLabel(editing.path_label ?? '')
      setWordsRaw((editing.words ?? []).join('\n'))
      setEnabled(editing.enabled)
    } else {
      setName('')
      setCategory('')
      setPathLabel('')
      setWordsRaw('')
      setEnabled(true)
    }
  }, [open, editing])

  const words = useMemo(() => parseWatchWords(wordsRaw), [wordsRaw])
  const dropped = useMemo(() => countTokens(wordsRaw) - words.length, [wordsRaw, words.length])

  const save = useMutation({
    mutationFn: (input: WatchCustomGroupInput) =>
      editing ? watchApi.updateCustom(editing.slug, input) : watchApi.createCustom(input),
    onSuccess: () => {
      toast({ title: '已保存，命中正在后台重算' })
      queryClient.invalidateQueries({ queryKey: ['watch'] })
      onSaved?.()
      onClose()
    },
    onError: (e) =>
      toast({
        title: editing ? '保存自定义分组失败' : '新建自定义分组失败',
        description: getErrorMessage(e, '请稍后重试'),
        variant: 'destructive',
      }),
  })

  const submit = () => {
    const trimmed = name.trim()
    if (!trimmed) {
      toast({ title: '请填写分组名称', variant: 'destructive' })
      return
    }
    if (trimmed.length > NAME_MAX) {
      toast({ title: `分组名称不能超过 ${NAME_MAX} 个字符`, variant: 'destructive' })
      return
    }
    if (words.length === 0) {
      toast({
        title: '自定义分组词条为空',
        description: '每个词条至少 2 个字符且不能是纯数字，请检查输入。',
        variant: 'destructive',
      })
      return
    }
    save.mutate({
      name: trimmed,
      category: category.trim() || undefined,
      path_label: pathLabel.trim() || undefined,
      words,
      enabled,
    })
  }

  return (
    <Modal
      open={open}
      title={editing ? `编辑自定义产品「${editing.name}」` : '新建自定义产品'}
      onCancel={onClose}
      width={560}
      footer={
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>取消</Button>
          <Button type="primary" className="btn-inverse" loading={save.isPending} onClick={submit}>
            保存
          </Button>
        </div>
      }
    >
      <div className="space-y-4 py-2">
        <div className="grid grid-cols-2 gap-3">
          <div className="space-y-1.5">
            <label className={labelCls}>名称 *</label>
            <Input
              placeholder="例如：我司对外门户"
              value={name}
              maxLength={NAME_MAX}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <div className="space-y-1.5">
            <label className={labelCls}>分类（可选）</label>
            <AutoComplete
              className="w-full"
              value={category}
              onChange={(v) => setCategory(v ?? '')}
              options={categories.map((c) => ({ value: c }))}
              placeholder="自由输入，可从内置分类里选"
              filterOption={(input, option) =>
                (option?.value ?? '').toLowerCase().includes(input.toLowerCase())
              }
            />
          </div>
        </div>
        <div className="space-y-1.5">
          <label className={labelCls}>路径标签（可选）</label>
          <Input
            placeholder="例如：/admin/login"
            value={pathLabel}
            onChange={(e) => setPathLabel(e.target.value)}
          />
        </div>
        <div className="space-y-1.5">
          <label className={labelCls}>产品词条 *</label>
          <Input.TextArea
            rows={6}
            placeholder={'用友 NC\nUFIDA\nYonyou'}
            value={wordsRaw}
            onChange={(e) => setWordsRaw(e.target.value)}
          />
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="text-ink-4">
              解析出 <span className="font-semibold tabular-nums text-ink-2">{words.length}</span>{' '}
              个有效词
              {dropped > 0 && <span className="ml-1 text-warn-text">已忽略 {dropped} 个不合规词条</span>}
            </span>
            <span className="text-ink-5">每行一个，也允许逗号 / 顿号 / 空格分隔</span>
          </div>
          <p className="text-xs leading-5 text-ink-5">
            每个词 ≥2 字符且非纯数字；中文名、英文名、别名各占一行效果最好。
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Switch checked={enabled} onChange={(v) => setEnabled(v)} />
          <span className="text-xs text-ink-3">启用（启用后参与「命中我方」匹配）</span>
        </div>
      </div>
    </Modal>
  )
}

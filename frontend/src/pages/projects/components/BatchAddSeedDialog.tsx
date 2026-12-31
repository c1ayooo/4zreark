import { useEffect, useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { Button, Input, Modal, Select } from 'antd'

import { seedKindLabel, type SeedKind } from '@/api/projects'
import { seedsApi, type SeedBatchResult } from '@/api/seeds'
import { useToast } from '@/components/ui/use-toast'

interface BatchAddSeedDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  projectId: number
  onAdded?: () => void
}

/** 批量添加种子（每行一个值）。采集目标页与资产组详情共用，避免两处提示和重试逻辑分叉。 */
export default function BatchAddSeedDialog({
  open,
  onOpenChange,
  projectId,
  onAdded,
}: BatchAddSeedDialogProps) {
  const { toast } = useToast()
  const [kind, setKind] = useState<SeedKind>('domain')
  const [text, setText] = useState('')
  const [result, setResult] = useState<SeedBatchResult | null>(null)

  useEffect(() => {
    if (!open) return
    setKind('domain')
    setText('')
    setResult(null)
  }, [open])

  const mutation = useMutation({
    mutationFn: async () => {
      const values = text
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean)
      return seedsApi.createBatch({
        project_id: projectId,
        items: values.map((value) => ({ kind, value })),
      })
    },
    onSuccess: (res) => {
      setResult(res.data ?? null)
      onAdded?.()
      if (res.data) {
        toast({
          title: `批量添加完成：新建 ${res.data.created} 个`,
          description:
            [
              res.data.duplicate ? `重复 ${res.data.duplicate}` : '',
              res.data.invalid ? `非法 ${res.data.invalid}` : '',
              res.data.failed ? `失败 ${res.data.failed}` : '',
            ]
              .filter(Boolean)
              .join(' · ') || undefined,
        })
      }
    },
    onError: (e: Error) =>
      toast({ title: '批量添加失败', description: e.message || '请稍后重试', variant: 'destructive' }),
  })

  return (
    <Modal
      open={open}
      onCancel={() => onOpenChange(false)}
      title="批量添加种子"
      width={560}
      footer={
        <div className="flex justify-end gap-2">
          <Button onClick={() => onOpenChange(false)}>关闭</Button>
          <Button
            type="primary"
            loading={mutation.isPending}
            disabled={!text.trim()}
            onClick={() => mutation.mutate()}
          >
            添加种子
          </Button>
        </div>
      }
    >
      <div className="space-y-3">
        <p className="text-muted-foreground text-sm">
          每行一个种子值，逐条保存；重复或非法的值不会中断整批。批量添加只创建种子，不自动创建周期计划，保存后可在列表里选择需要采集的目标。
        </p>
        <div className="flex items-center gap-2">
          <span className="text-muted-foreground text-sm">类型</span>
          <Select
            className="w-40"
            value={kind}
            onChange={(v) => setKind(v)}
            options={Object.entries(seedKindLabel).map(([value, label]) => ({ value, label }))}
          />
        </div>
        <Input.TextArea
          rows={7}
          placeholder={'每行一个种子值，例如：\nexample.com\nfoo.example.org'}
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
        {result && (
          <div className="bg-muted/20 rounded-md border p-3 text-sm">
            <p>
              共 {result.requested} 条：新建 <b>{result.created}</b> · 重复 {result.duplicate} · 非法{' '}
              {result.invalid} · 失败 {result.failed}
            </p>
            {result.items
              .filter((it) => it.status !== 'created' && it.status !== 'created_plan_failed')
              .slice(0, 8)
              .map((it, i) => (
                <p key={i} className="text-muted-foreground text-xs">
                  {it.value}: {it.status}
                  {it.error ? `（${it.error}）` : ''}
                </p>
              ))}
          </div>
        )}
      </div>
    </Modal>
  )
}

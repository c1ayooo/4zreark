import { useEffect, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, Check, Pencil, RefreshCw, X } from 'lucide-react'
import { Button, Input, Modal, Skeleton } from 'antd'

import {
  projectGroupApi,
  type ProjectGroup,
  type ProjectGroupInput,
} from '@/api/projectGroups'
import { useToast } from '@/components/ui/use-toast'
import { useConfirm } from '@/components/common/confirm-provider'

interface GroupManageModalProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  groups: ProjectGroup[]
  loading: boolean
  error: boolean
  onRetry: () => void
}

/**
 * 集团管理弹窗：新建 / 改名 / 删除。
 * 删除非空集团由后端拒绝（400，含旗下项目数），这里 useConfirm 先说明规则、
 * 失败后把后端文案原样透出；改派项目在项目卡片上的「移动到集团」完成。
 */
export default function GroupManageModal({
  open,
  onOpenChange,
  groups,
  loading,
  error,
  onRetry,
}: GroupManageModalProps) {
  const queryClient = useQueryClient()
  const { toast } = useToast()
  const confirm = useConfirm()

  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [editingId, setEditingId] = useState<number | null>(null)
  const [editName, setEditName] = useState('')
  const [editDescription, setEditDescription] = useState('')

  useEffect(() => {
    if (!open) {
      setName('')
      setDescription('')
      setEditingId(null)
    }
  }, [open])

  const invalidate = () => queryClient.invalidateQueries({ queryKey: ['project-groups'] })

  const reportError = (fallback: string) => (e: unknown) => {
    const err = e as { message?: string }
    toast({ title: fallback, description: err?.message, variant: 'destructive' })
  }

  const createMutation = useMutation({
    mutationFn: (input: ProjectGroupInput) => projectGroupApi.create(input),
    onSuccess: (res) => {
      toast({ title: res.message || '集团已创建' })
      setName('')
      setDescription('')
      invalidate()
    },
    onError: reportError('创建集团失败'),
  })

  const updateMutation = useMutation({
    mutationFn: ({ id, input }: { id: number; input: ProjectGroupInput }) =>
      projectGroupApi.update(id, input),
    onSuccess: (res) => {
      toast({ title: res.message || '集团已更新' })
      setEditingId(null)
      invalidate()
    },
    onError: reportError('更新集团失败'),
  })

  const deleteMutation = useMutation({
    mutationFn: (id: number) => projectGroupApi.remove(id),
    onSuccess: (res) => {
      toast({ title: res.message || '集团已删除' })
      invalidate()
    },
    onError: reportError('删除集团失败'),
  })

  const submitCreate = () => {
    if (!name.trim() || createMutation.isPending) return
    createMutation.mutate({ name: name.trim(), description: description.trim() })
  }

  const startEdit = (g: ProjectGroup) => {
    setEditingId(g.id)
    setEditName(g.name)
    setEditDescription(g.description)
  }

  const submitEdit = () => {
    if (editingId == null || !editName.trim() || updateMutation.isPending) return
    updateMutation.mutate({
      id: editingId,
      input: { name: editName.trim(), description: editDescription.trim() },
    })
  }

  const remove = async (g: ProjectGroup) => {
    const ok = await confirm({
      title: `删除集团「${g.name}」？`,
      description:
        g.project_count > 0
          ? `该集团下有 ${g.project_count} 个资产组，需先把它们改派到其他集团才能删除。`
          : '删除后不可恢复。',
      confirmText: '删除',
      destructive: true,
    })
    if (!ok) return
    deleteMutation.mutate(g.id, {
      onError: (e) => {
        // 非空集团的后端文案（「集团下仍有项目（共 N 个），请先解绑或改派后再删除」）原样透出
        const err = e as { message?: string }
        toast({ title: '删除集团失败', description: err?.message, variant: 'destructive' })
      },
    })
  }

  return (
    <Modal
      open={open}
      onCancel={() => onOpenChange(false)}
      width={560}
      title="集团管理"
      footer={null}
    >
      {/* 新建 */}
      <div className="bg-s2 border-line-soft rounded-ctl space-y-2 border p-3">
        <div className="flex gap-2">
          <Input
            placeholder="集团名称（必填）"
            value={name}
            maxLength={128}
            onChange={(e) => setName(e.target.value)}
            onPressEnter={submitCreate}
          />
          <Button
            type="primary"
            loading={createMutation.isPending}
            disabled={!name.trim()}
            onClick={submitCreate}
          >
            新建集团
          </Button>
        </div>
        <Input
          placeholder="描述（可选）"
          value={description}
          maxLength={2000}
          onChange={(e) => setDescription(e.target.value)}
          onPressEnter={submitCreate}
        />
      </div>

      {/* 列表三态 */}
      <div className="mt-3 max-h-80 space-y-1 overflow-y-auto">
        {loading ? (
          <div className="space-y-2 p-1">
            {Array.from({ length: 3 }).map((_, i) => (
              <Skeleton key={i} active title={false} paragraph={{ rows: 1, width: '70%' }} />
            ))}
          </div>
        ) : error ? (
          <div className="text-ink-4 flex flex-col items-center gap-2 py-8 text-sm">
            <AlertTriangle className="text-destructive size-5" />
            集团列表加载失败
            <Button size="small" onClick={onRetry}>
              <RefreshCw className="mr-1.5 size-3.5" />
              重试
            </Button>
          </div>
        ) : groups.length === 0 ? (
          <p className="text-ink-5 py-8 text-center text-sm">
            还没有集团，在上方建第一个集团。
          </p>
        ) : (
          groups.map((g) =>
            editingId === g.id ? (
              <div key={g.id} className="border-line-soft rounded-ctl space-y-2 border p-2.5">
                <Input
                  value={editName}
                  maxLength={128}
                  onChange={(e) => setEditName(e.target.value)}
                  placeholder="集团名称"
                />
                <Input
                  value={editDescription}
                  maxLength={2000}
                  onChange={(e) => setEditDescription(e.target.value)}
                  placeholder="描述"
                />
                <div className="flex justify-end gap-1.5">
                  <Button
                    size="small"
                    icon={<X className="size-3" />}
                    onClick={() => setEditingId(null)}
                  >
                    取消
                  </Button>
                  <Button
                    size="small"
                    type="primary"
                    icon={<Check className="size-3" />}
                    loading={updateMutation.isPending && updateMutation.variables?.id === g.id}
                    disabled={!editName.trim()}
                    onClick={submitEdit}
                  >
                    保存
                  </Button>
                </div>
              </div>
            ) : (
              <div
                key={g.id}
                className="border-line-soft hover:bg-s2 group flex items-center gap-2 rounded-ctl border px-2.5 py-2"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex items-baseline gap-2">
                    <span className="text-ink-1 truncate text-sm font-medium">{g.name}</span>
                    <span className="text-ink-5 shrink-0 text-xs tabular-nums">
                      {g.project_count} 个资产组
                    </span>
                  </div>
                  {g.description && (
                    <p className="text-ink-5 truncate text-xs">{g.description}</p>
                  )}
                </div>
                <div className="flex shrink-0 items-center gap-0.5 opacity-0 transition-opacity group-hover:opacity-100">
                  <Button
                    type="text"
                    size="small"
                    className="h-6 px-1.5 text-xs"
                    onClick={() => startEdit(g)}
                  >
                    <Pencil className="size-3" />
                  </Button>
                  <Button
                    type="text"
                    size="small"
                    danger
                    className="h-6 px-1.5 text-xs"
                    onClick={() => remove(g)}
                  >
                    删除
                  </Button>
                </div>
              </div>
            )
          )
        )}
      </div>
    </Modal>
  )
}

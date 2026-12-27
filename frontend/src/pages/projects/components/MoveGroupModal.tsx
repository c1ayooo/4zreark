import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, RefreshCw } from 'lucide-react'
import { Button, Modal, Select } from 'antd'

import { projectGroupApi } from '@/api/projectGroups'
import type { Project } from '@/api/projects'
import { useToast } from '@/components/ui/use-toast'
import { useProjectGroups } from '@/pages/projects/useProjectGroups'

interface MoveGroupModalProps {
  project: Project | null
  open: boolean
  onClose: () => void
}

/**
 * 「移动到集团」弹窗（项目卡片行操作）：把单个项目改派到目标集团。
 * 后端 assign 是覆盖式改派（UPDATE projects.group_id），没有「移出集团」接口，
 * 所以这里只能选集团；当前所在集团置灰标「当前」，选中即保存。
 */
export default function MoveGroupModal({ project, open, onClose }: MoveGroupModalProps) {
  const queryClient = useQueryClient()
  const { toast } = useToast()
  const [targetId, setTargetId] = useState<number | null>(null)

  const groups = useProjectGroups()

  useEffect(() => {
    if (open) setTargetId(null)
  }, [open, project?.id])

  const options = useMemo(
    () =>
      (groups.data ?? []).map((g) => ({
        value: g.id,
        label: g.project_count > 0 ? `${g.name}（${g.project_count}）` : g.name,
        disabled: project != null && project.group_id === g.id,
      })),
    [groups.data, project],
  )

  const currentGroup = groups.data?.find((g) => g.id === project?.group_id)

  const assignMutation = useMutation({
    mutationFn: (groupId: number) => projectGroupApi.assign(groupId, [project!.id]),
    onSuccess: (res) => {
      const failed = res.data?.failed ?? []
      toast({
        title: res.message || '资产组已改派',
        description:
          failed.length > 0
            ? `失败资产组 ID：${failed.map((n) => `#${n}`).join('、')}`
            : undefined,
        variant: failed.length > 0 ? 'destructive' : 'default',
      })
      queryClient.invalidateQueries({ queryKey: ['project-groups'] })
      queryClient.invalidateQueries({ queryKey: ['projects'] })
      onClose()
    },
    onError: (e) => {
      const err = e as { message?: string }
      toast({ title: '改派失败', description: err?.message, variant: 'destructive' })
    },
  })

  return (
    <Modal
      open={open}
      onCancel={onClose}
      width={440}
      title="移动到集团"
      okText="移动"
      okButtonProps={{
        disabled: targetId == null || targetId === project?.group_id,
        loading: assignMutation.isPending,
      }}
      onOk={() => targetId != null && assignMutation.mutate(targetId)}
    >
      <p className="text-muted-foreground mb-3 text-sm">
        把「{project?.name}」归集到集团。集团只做归集与汇总，不改变资产组权限。
      </p>

      {groups.isError ? (
        <div className="text-muted-foreground flex flex-col items-center gap-2 py-4 text-sm">
          <AlertTriangle className="text-destructive size-5" />
          集团列表加载失败
          <Button size="small" onClick={() => groups.refetch()}>
            <RefreshCw className="mr-1.5 size-3.5" />
            重试
          </Button>
        </div>
      ) : (
        <>
          {currentGroup && (
            <p className="text-muted-foreground mb-2 text-xs">
              当前在「{currentGroup.name}」，换选其他集团即改派。
            </p>
          )}
          <Select
            className="w-full"
            placeholder={groups.isLoading ? '集团加载中…' : '选择目标集团'}
            loading={groups.isLoading}
            value={targetId ?? undefined}
            onChange={(v) => setTargetId(v)}
            options={options}
            notFoundContent="还没有集团，先在左侧「集团 → 管理」里新建"
          />
        </>
      )}
    </Modal>
  )
}

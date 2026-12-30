import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, RefreshCw } from 'lucide-react'
import { Button, Modal, Select } from 'antd'

import { projectGroupApi } from '@/api/projectGroups'
import type { Project } from '@/api/projects'
import { useToast } from '@/components/ui/use-toast'
import { useProjectGroups } from '@/pages/projects/useProjectGroups'

interface MoveGroupModalProps {
  /** 支持批量：表格视图勾选多行、卡片行内单条（传单元素数组）共用一份 */
  projects: Project[] | null
  open: boolean
  onClose: () => void
}

/**
 * 「移动到集团」弹窗：把资产组改派到目标集团（后端 assign 是覆盖式改派，
 * 没有「移出集团」接口，所以这里只能选集团）。「当前」判定改为全选均在
 * 该集团时置灰——批量下允许混合来源，落进所在集团的项目由后端幂等处理。
 */
export default function MoveGroupModal({ projects, open, onClose }: MoveGroupModalProps) {
  const queryClient = useQueryClient()
  const { toast } = useToast()
  const [targetId, setTargetId] = useState<number | null>(null)

  const groups = useProjectGroups()

  const ids = useMemo(() => (projects ?? []).map((p) => p.id), [projects])

  useEffect(() => {
    if (open) setTargetId(null)
  }, [open])

  const options = useMemo(
    () =>
      (groups.data ?? []).map((g) => ({
        value: g.id,
        label: g.project_count > 0 ? `${g.name}（${g.project_count}）` : g.name,
        // 全部已在该集团时禁选（无意义改派）；部分在则允许——覆盖式改派本就幂等
        disabled: ids.length > 0 && ids.every((id) => projects?.find((p) => p.id === id)?.group_id === g.id),
      })),
    [groups.data, ids, projects],
  )

  const assignMutation = useMutation({
    mutationFn: (groupId: number) => projectGroupApi.assign(groupId, ids),
    onSuccess: (res) => {
      const failed = res.data?.failed ?? []
      toast({
        title: res.message || `已改派 ${ids.length - failed.length} 个资产组`,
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

  const targetLabel = projects?.length === 1 ? `「${projects[0].name}」` : `${projects?.length ?? 0} 个资产组`

  return (
    <Modal
      open={open}
      onCancel={onClose}
      width={440}
      title="移动到集团"
      okText="移动"
      okButtonProps={{
        disabled: targetId == null,
        loading: assignMutation.isPending,
      }}
      onOk={() => targetId != null && assignMutation.mutate(targetId)}
    >
      <p className="text-muted-foreground mb-3 text-sm">
        把{targetLabel}归集到集团。集团只做归集与汇总，不改变资产组权限。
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
        <Select
          className="w-full"
          placeholder={groups.isLoading ? '集团加载中…' : '选择目标集团'}
          loading={groups.isLoading}
          value={targetId ?? undefined}
          onChange={(v) => setTargetId(v)}
          options={options}
          notFoundContent="还没有集团，先在左侧「集团 → 管理」里新建"
        />
      )}
    </Modal>
  )
}

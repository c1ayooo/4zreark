import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button, Empty, Input, Modal, Tag, Tooltip } from 'antd'
import { Plus, ShieldOff } from 'lucide-react'
import { githubMonitorApi, type GitHubSuppression } from '@/api/githubMonitor'
import { useConfirm } from '@/components/common/confirm-provider'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'
import { formatDate } from '@/lib/utils'
import { LEAK_OPS_KEY } from './shared'

// 噪音仓库屏蔽管理（UI-DESIGN §6.17）：工具栏「已屏蔽仓库」弹层——
// 仓库全名 + 屏蔽时间列表、新增、删除（useConfirm 二次确认）。
// 只管 repo 型屏蔽；org / 路径通配 / 规则名 / 指纹前缀在页底「抑制与规则治理」卡维护。

interface RepoSuppressionsModalProps {
  open: boolean
  onClose: () => void
}

export default function RepoSuppressionsModal({ open, onClose }: RepoSuppressionsModalProps) {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const [pattern, setPattern] = useState('')
  const [note, setNote] = useState('')

  const suppressionsQuery = useQuery({
    queryKey: [...LEAK_OPS_KEY, 'suppressions'],
    queryFn: () => githubMonitorApi.listSuppressions(),
    enabled: open,
  })
  // 只展示 repo 型（噪音仓库屏蔽口径）；其余类型由页底治理卡管理
  const repos = (suppressionsQuery.data?.data?.suppressions ?? []).filter(
    (s: GitHubSuppression) => s.pattern_type === 'repo',
  )

  const invalidate = () => queryClient.invalidateQueries({ queryKey: LEAK_OPS_KEY })

  const addMutation = useMutation({
    mutationFn: () =>
      githubMonitorApi.addSuppression({
        pattern_type: 'repo',
        pattern: pattern.trim(),
        note: note.trim() || '噪音仓库屏蔽',
      }),
    onSuccess: () => {
      toast({ title: '已屏蔽该仓库' })
      setPattern('')
      setNote('')
      invalidate()
    },
    onError: (e: Error) => toast({ title: '屏蔽失败', description: e.message, variant: 'destructive' }),
  })

  const removeMutation = useMutation({
    mutationFn: (id: string) => githubMonitorApi.deleteSuppression(id),
    onSuccess: () => {
      toast({ title: '已解除屏蔽' })
      invalidate()
    },
    onError: (e: Error) => toast({ title: '解除失败', description: e.message, variant: 'destructive' }),
  })

  const onRemove = async (s: GitHubSuppression) => {
    if (
      await confirm({
        title: '解除仓库屏蔽？',
        description: `解除后 ${s.pattern} 的新命中会重新进入待研判队列。`,
        confirmText: '解除',
        destructive: true,
      })
    ) {
      removeMutation.mutate(s.id)
    }
  }

  return (
    <Modal
      title={
        <span className="flex items-center gap-2">
          <ShieldOff className="size-4" /> 已屏蔽仓库
        </span>
      }
      open={open}
      onCancel={onClose}
      footer={null}
      width={560}
    >
      <div className="space-y-3">
        <p className="text-xs text-muted-foreground">
          命中屏蔽仓库的发现不再进入待研判队列；组织 / 路径 / 规则名 / 指纹前缀口径在页底「抑制与规则治理」卡维护。
        </p>
        <div className="flex flex-wrap gap-2">
          <Input
            size="small"
            className="w-56"
            placeholder="仓库全名（owner/name）"
            value={pattern}
            onChange={(e) => setPattern(e.target.value)}
            onPressEnter={() => pattern.trim() && addMutation.mutate()}
            allowClear
          />
          <Input
            size="small"
            className="w-40"
            placeholder="备注（可选）"
            value={note}
            onChange={(e) => setNote(e.target.value)}
            allowClear
          />
          <Button
            size="small"
            type="primary"
            icon={<Plus className="size-3.5" />}
            disabled={!pattern.trim()}
            loading={addMutation.isPending}
            onClick={() => addMutation.mutate()}
          >
            屏蔽
          </Button>
        </div>
        <div className="max-h-72 space-y-1.5 overflow-auto">
          {suppressionsQuery.isLoading ? (
            <div className="py-6 text-center text-xs text-muted-foreground">加载中…</div>
          ) : suppressionsQuery.isError ? (
            /* 查询失败显式报错＋重试（§6.2）：屏蔽规则不能吞成「暂无」空态 */
            <div className="flex flex-col items-center gap-2 py-5">
              <p className="text-xs text-destructive">
                屏蔽规则加载失败：{getErrorMessage(suppressionsQuery.error, '未知错误')}
              </p>
              <Button size="small" onClick={() => suppressionsQuery.refetch()}>
                重试
              </Button>
            </div>
          ) : repos.length === 0 ? (
            <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无屏蔽仓库" className="py-4" />
          ) : (
            repos.map((s) => (
              <div
                key={s.id}
                className="flex items-center justify-between gap-2 rounded-ctl border border-border bg-card/40 px-2.5 py-1.5"
              >
                <div className="min-w-0">
                  <div className="truncate font-mono text-xs text-foreground">{s.pattern}</div>
                  <div className="truncate text-[10px] text-muted-foreground">
                    {formatDate(s.created_at)}
                    {s.created_by ? ` · ${s.created_by}` : ''}
                    {s.note ? ` · ${s.note}` : ''}
                  </div>
                </div>
                <Tooltip title="解除屏蔽">
                  <Button size="small" danger ghost loading={removeMutation.isPending && removeMutation.variables === s.id} onClick={() => onRemove(s)}>
                    解除
                  </Button>
                </Tooltip>
              </div>
            ))
          )}
        </div>
        {repos.length > 0 && (
          <div className="text-right text-[10px] text-muted-foreground">
            <Tag className="m-0">{repos.length}</Tag> 个仓库被屏蔽
          </div>
        )}
      </div>
    </Modal>
  )
}

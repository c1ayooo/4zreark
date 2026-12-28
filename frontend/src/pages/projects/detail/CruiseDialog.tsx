import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Modal, Table, Tooltip } from 'antd'
import type { TableProps } from 'antd'
import { History, Pencil, Play, Plus, Power, PowerOff, Trash2 } from 'lucide-react'
import { cruiseApi } from '@/api/cruise'
import type { CollectionCruiseSummary } from '@/api/collectionOverview'
import CruiseEditDialog, { cruiseIncludesVulnScan } from '@/components/cruise/CruiseEditDialog'
import CruiseLogsDialog from '@/components/cruise/CruiseLogsDialog'
import { useConfirm } from '@/components/common/confirm-provider'
import ErrorPanel from '@/components/common/ErrorPanel'
import { PulseDot } from '@/components/common/PulseDot'
import { StatusTag } from '@/components/ui/StatusTag'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'
import { cn, formatDate } from '@/lib/utils'
import { ghostIconBtn, secondaryBtn } from './shared'

// 巡航弹窗（UI-DESIGN §6.12「巡航弹窗」）：头部「巡航 …」按钮点开。
// 列出本组全部巡航——巡航与资产组一对多（cruise_tasks.project_id），所以按列表处理而不是单条表单；
// 行内 启停 / 立即执行 / 运行日志 / 编辑 / 删除，右上「新建巡航」。编辑与新建都走公共的
// CruiseEditDialog（编辑先 GET /cruises/:id 取全量再开窗，关闭即清 ['cruises'] 缓存——与 /planning 同一用法）。
// 监控计划（monitoring_plans）是另一套表另一套接口，不在这里，见「采集目标」页签。

const KIND_LABEL: Record<string, string> = {
  scan: '扫描巡航',
  digital_assets: '数字资产采集',
  enterprise_deep: '企业深度采集',
}

const TASK_TYPE_LABEL: Record<string, string> = {
  full: '全量扫描',
  subdomain: '子域名扫描',
  port_scan: '端口扫描',
  fingerprint: '指纹识别',
  vuln_scan: '漏洞扫描',
  dir_scan: '目录扫描',
  crawler: '爬虫扫描',
  collection: '信息收集',
}

const LAST_STATUS_LABEL: Record<string, { label: string; variant: 'success' | 'destructive' | 'info' | 'secondary' | 'warning' }> = {
  success: { label: '成功', variant: 'success' },
  failed: { label: '失败', variant: 'destructive' },
  running: { label: '执行中', variant: 'info' },
  timeout: { label: '超时', variant: 'warning' },
  cancelled: { label: '已取消', variant: 'secondary' },
}

export interface CruiseDialogProps {
  open: boolean
  onClose: () => void
  projectId: number
  /** 本组全部巡航摘要（聚合接口，updated_at 倒序） */
  cruises: CollectionCruiseSummary[]
  loading: boolean
  error: unknown
  onRetry: () => void
  /** 任一写操作成功后：宿主据此失效 collection-overview 与 /planning 的门面查询 */
  onChanged: () => void
}

export default function CruiseDialog({
  open,
  onClose,
  projectId,
  cruises,
  loading,
  error,
  onRetry,
  onChanged,
}: CruiseDialogProps) {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()

  // 行内编辑 / 运行日志：摘要只有部分字段，先取巡航详情再开窗
  const [dialog, setDialog] = useState<{ kind: 'edit' | 'logs'; id: string } | null>(null)
  const [createOpen, setCreateOpen] = useState(false)
  const detail = useQuery({
    queryKey: ['cruises', 'detail', dialog?.id ?? ''],
    queryFn: () => cruiseApi.getCruise(dialog!.id),
    enabled: !!dialog,
  })
  const dialogCruise = dialog && detail.data?.id === dialog.id ? detail.data : null
  // 关闭即清掉巡航详情缓存：重开同一条时强制重取，否则 useQuery 先吐旧缓存就开窗，
  // 二次编辑看到的是旧配置、直接保存会把旧值静默写回（PlanningPage 同一处理）。
  const closeDialog = () => {
    queryClient.removeQueries({ queryKey: ['cruises'] })
    setDialog(null)
  }
  useEffect(() => {
    if (dialog && detail.isError) {
      toast({ title: getErrorMessage(detail.error, '读取巡航任务失败'), variant: 'destructive' })
      setDialog(null)
    }
  }, [dialog, detail.isError, detail.error, toast])

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['collection-overview', projectId] })
    queryClient.invalidateQueries({ queryKey: ['schedule'] })
    onChanged()
  }
  const onError = (fallback: string) => (e: unknown) =>
    toast({ title: getErrorMessage(e, fallback), variant: 'destructive' })

  const runCruise = useMutation({
    mutationFn: (c: CollectionCruiseSummary) => cruiseApi.runCruise(c.id),
    onSuccess: () => {
      toast({ title: '巡航已触发执行' })
      invalidate()
    },
    onError: onError('触发巡航失败'),
  })
  const toggleCruise = useMutation({
    mutationFn: ({ id, enable }: { id: string; enable: boolean }) =>
      enable ? cruiseApi.enableCruise(id) : cruiseApi.disableCruise(id),
    onSuccess: (_, { enable }) => {
      toast({ title: enable ? '巡航已启用' : '巡航已停用' })
      invalidate()
    },
    onError: onError('操作失败'),
  })
  const deleteCruise = useMutation({
    mutationFn: (id: string) => cruiseApi.deleteCruise(id),
    onSuccess: () => {
      toast({ title: '巡航任务已删除' })
      invalidate()
    },
    onError: onError('删除巡航任务失败'),
  })

  // 启用带漏洞验证的巡航先确认（硬规则 4：危险能力显式开启）；停用不确认
  const onToggle = async (c: CollectionCruiseSummary) => {
    const enable = c.status === 'disabled'
    if (enable && cruiseIncludesVulnScan(c.task_type)) {
      const ok = await confirm({
        title: `启用「${c.name}」？`,
        description: '这条巡航的任务类型包含漏洞验证，启用后会按周期对资产组资产发起漏洞扫描。',
        confirmText: '启用',
      })
      if (!ok) return
    }
    toggleCruise.mutate({ id: c.id, enable })
  }

  const onDelete = async (c: CollectionCruiseSummary) => {
    const ok = await confirm({
      title: `删除巡航「${c.name}」？`,
      description: '执行日志将一并删除，历史不可恢复。',
      confirmText: '删除',
      destructive: true,
    })
    if (ok) deleteCruise.mutate(c.id)
  }

  const busy = runCruise.isPending || toggleCruise.isPending || deleteCruise.isPending

  const columns: TableProps<CollectionCruiseSummary>['columns'] = [
    {
      title: '名称',
      dataIndex: 'name',
      key: 'name',
      render: (_, c) => (
        <div className="flex min-w-0 flex-col">
          <span className="truncate text-[13px] font-semibold text-ink-1" title={c.name}>
            {c.name}
          </span>
          <span className="truncate text-xs text-ink-5">
            {KIND_LABEL[c.kind] ?? c.kind ?? '扫描巡航'}
            {c.kind !== 'digital_assets' && c.kind !== 'enterprise_deep' && c.task_type
              ? ` · ${TASK_TYPE_LABEL[c.task_type] ?? c.task_type}`
              : ''}
          </span>
        </div>
      ),
    },
    {
      title: '节奏',
      dataIndex: 'schedule_label',
      key: 'schedule_label',
      width: 150,
      render: (_, c) => (
        <span className="font-mono text-xs text-ink-3" title={c.cron_expr}>
          {c.schedule_label || c.cron_expr || '—'}
        </span>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 90,
      render: (_, c) => {
        const map = {
          enabled: { label: '启用', variant: 'success' as const },
          running: { label: '执行中', variant: 'info' as const },
          disabled: { label: '已停用', variant: 'secondary' as const },
        }
        const meta = map[c.status as keyof typeof map] ?? { label: c.status, variant: 'secondary' as const }
        return (
          <StatusTag variant={meta.variant}>
            {c.status === 'running' && <PulseDot className="mr-1.5 align-[-0.125em]" />}
            {meta.label}
          </StatusTag>
        )
      },
    },
    {
      title: '最近执行',
      key: 'last_run',
      width: 180,
      render: (_, c) => {
        const last = LAST_STATUS_LABEL[c.last_status]
        return (
          <div className="flex flex-col gap-0.5 tabular-nums">
            <span className="text-xs text-ink-3">
              {c.last_run_at ? formatDate(c.last_run_at) : '尚未执行'}
              {last && <span className={cn('ml-1.5', last.variant === 'destructive' && 'text-poison-text')}>· {last.label}</span>}
            </span>
            {c.status !== 'disabled' && c.next_run_at && (
              <span className="text-xs text-ink-5">下次 {formatDate(c.next_run_at)}</span>
            )}
            {c.last_task_id && c.last_task_id !== '000000000000000000000000' && (
              <Link to={`/tasks/${c.last_task_id}`} className="text-xs text-info hover:underline">
                关联任务
              </Link>
            )}
          </div>
        )
      },
    },
    {
      title: '操作',
      key: 'actions',
      width: 168,
      align: 'right',
      render: (_, c) => (
        <div className="flex items-center justify-end gap-0.5">
          <Tooltip title={c.status !== 'disabled' ? '立即执行' : '停用中的巡航先启用再执行'}>
            <span>
              <button
                type="button"
                aria-label="立即执行"
                disabled={c.status === 'disabled' || busy}
                onClick={() => runCruise.mutate(c)}
                className={ghostIconBtn}
              >
                <Play className="h-4 w-4" aria-hidden />
              </button>
            </span>
          </Tooltip>
          <Tooltip title={c.status === 'disabled' ? '启用' : '停用'}>
            <span>
              <button
                type="button"
                aria-label={c.status === 'disabled' ? '启用' : '停用'}
                disabled={busy}
                onClick={() => onToggle(c)}
                className={ghostIconBtn}
              >
                {c.status === 'disabled' ? <Power className="h-4 w-4" aria-hidden /> : <PowerOff className="h-4 w-4" aria-hidden />}
              </button>
            </span>
          </Tooltip>
          <Tooltip title="运行日志">
            <span>
              <button
                type="button"
                aria-label="运行日志"
                onClick={() => setDialog({ kind: 'logs', id: c.id })}
                className={ghostIconBtn}
              >
                <History className="h-4 w-4" aria-hidden />
              </button>
            </span>
          </Tooltip>
          <Tooltip title="编辑">
            <span>
              <button
                type="button"
                aria-label="编辑"
                onClick={() => setDialog({ kind: 'edit', id: c.id })}
                className={ghostIconBtn}
              >
                <Pencil className="h-4 w-4" aria-hidden />
              </button>
            </span>
          </Tooltip>
          <Tooltip title="删除">
            <span>
              <button
                type="button"
                aria-label="删除"
                disabled={busy}
                onClick={() => onDelete(c)}
                className={cn(ghostIconBtn, 'hover:text-poison-text')}
              >
                <Trash2 className="h-4 w-4" aria-hidden />
              </button>
            </span>
          </Tooltip>
        </div>
      ),
    },
  ]

  return (
    <>
      <Modal
        open={open}
        onCancel={onClose}
        title="巡航"
        width={960}
        footer={null}
        destroyOnHidden
      >
        <div className="space-y-3">
          <div className="flex items-center justify-between gap-3">
            <span className="text-xs text-ink-5 tabular-nums">
              {error ? '—' : loading ? '…' : `共 ${cruises.length} 条`}
            </span>
            <button type="button" className={secondaryBtn} onClick={() => setCreateOpen(true)}>
              <Plus className="h-3.5 w-3.5" aria-hidden />
              新建巡航
            </button>
          </div>

          {error ? (
            <ErrorPanel error={error} onRetry={onRetry} title="巡航列表读取失败" />
          ) : (
            <Table<CollectionCruiseSummary>
              className="[&_.ant-table]:bg-transparent"
              size="small"
              columns={columns}
              dataSource={cruises}
              rowKey="id"
              loading={loading}
              pagination={false}
              locale={{
                emptyText: (
                  <div className="py-8 text-center text-sm text-ink-4">
                    本资产组还没有巡航
                    <div className="mt-2">
                      <button type="button" className={secondaryBtn} onClick={() => setCreateOpen(true)}>
                        <Plus className="h-3.5 w-3.5" aria-hidden />
                        新建巡航
                      </button>
                    </div>
                  </div>
                ),
              }}
            />
          )}
        </div>
      </Modal>

      {/* 编辑：摘要只有部分字段，先 GET /cruises/:id 取全量再开窗 */}
      {dialog?.kind === 'edit' && dialogCruise && (
        <CruiseEditDialog
          cruise={dialogCruise}
          open
          onOpenChange={(o) => {
            if (!o) {
              closeDialog()
              invalidate()
            }
          }}
        />
      )}
      {dialog?.kind === 'logs' && dialogCruise && (
        <CruiseLogsDialog cruise={dialogCruise} open onOpenChange={(o) => !o && closeDialog()} />
      )}
      <CruiseEditDialog
        mode="create"
        lockProjectId={projectId}
        open={createOpen}
        onOpenChange={setCreateOpen}
        onSaved={() => invalidate()}
      />
    </>
  )
}

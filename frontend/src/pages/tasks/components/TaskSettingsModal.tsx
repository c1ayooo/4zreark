import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button, InputNumber, Modal, Tag } from 'antd'
import { Loader2, RotateCcw, Save } from 'lucide-react'
import { taskApi, type Task, type TaskThrottleOverride, type TaskThrottleValues } from '@/api/tasks'
import { useToast } from '@/components/ui/use-toast'
import { useAuthStore } from '@/store/auth'
import { getErrorMessage } from '@/lib/errors'
import { cn, formatDate } from '@/lib/utils'
import { DetailBlock } from './DetailBits'
import { getStatusLabel, scanTypeLabels, TAG_SECONDARY, taskConfigSummary } from '../taskMeta'

const throttleFields: {
  key: keyof TaskThrottleValues
  label: string
  min: number
  max: number
  hint?: string
}[] = [
  { key: 'rate_per_sec', label: '请求 / 秒', min: 1, max: 1000 },
  { key: 'module_concurrency', label: '模块并发', min: 0, max: 256, hint: '0=按速率自动' },
  { key: 'target_delay_ms', label: '目标间隔 ms', min: 0, max: 60000 },
  { key: 'host_concurrency', label: '端口主机并发', min: 1, max: 32 },
  { key: 'tool_process_limit', label: '工具进程上限', min: 1, max: 16 },
  { key: 'tool_threads', label: '工具线程', min: 0, max: 256, hint: '0=跟随模块' },
  { key: 'fingerprint_concurrency', label: '指纹并发', min: 0, max: 256, hint: '0=跟随模块' },
  { key: 'fingerprint_delay_ms', label: '指纹间隔 ms', min: 0, max: 60000, hint: '0=跟随目标间隔' },
]

// 任务设置：上半部分是运行节奏（运行中后续目标生效），下半部分是只读任务档案。
export default function TaskSettingsModal({
  task,
  open,
  onClose,
}: {
  task: Task
  open: boolean
  onClose: () => void
}) {
  const queryClient = useQueryClient()
  const { toast } = useToast()
  const role = useAuthStore((state) => state.user?.role)
  const canWrite = role === 'admin' || role === 'operator'
  const [form, setForm] = useState<TaskThrottleValues | null>(null)
  const [dirty, setDirty] = useState(false)

  const throttleQuery = useQuery({
    queryKey: ['task-throttle', task.id],
    queryFn: () => taskApi.getTaskThrottle(task.id),
    enabled: open,
    refetchInterval: open && task.status === 'running' ? 3000 : false,
  })

  useEffect(() => {
    if (!dirty && throttleQuery.data?.data) {
      setForm(throttleQuery.data.data.effective)
    }
  }, [dirty, throttleQuery.data])

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['task-throttle', task.id] })
    queryClient.invalidateQueries({ queryKey: ['task', task.id] })
  }

  const saveMutation = useMutation({
    mutationFn: (override: TaskThrottleOverride) => taskApi.setTaskThrottle(task.id, override),
    onSuccess: (response) => {
      if (response.data) setForm(response.data.effective)
      setDirty(false)
      invalidate()
      toast({ title: '运行节奏已更新' })
    },
    onError: (error) => {
      toast({ title: '更新失败', description: getErrorMessage(error), variant: 'destructive' })
    },
  })

  const save = () => {
    if (!form) return
    // 跟随项的 0 是展示口径；PUT 全量替换时省略它们即清除旧覆盖。
    saveMutation.mutate({
      rate_per_sec: form.rate_per_sec,
      target_delay_ms: form.target_delay_ms,
      host_concurrency: form.host_concurrency,
      tool_process_limit: form.tool_process_limit,
      ...(form.module_concurrency > 0 ? { module_concurrency: form.module_concurrency } : {}),
      ...(form.tool_threads > 0 ? { tool_threads: form.tool_threads } : {}),
      ...(form.fingerprint_concurrency > 0
        ? { fingerprint_concurrency: form.fingerprint_concurrency }
        : {}),
      ...(form.fingerprint_delay_ms > 0 ? { fingerprint_delay_ms: form.fingerprint_delay_ms } : {}),
    })
  }

  const budget = throttleQuery.data?.data?.budget
  const auto = throttleQuery.data?.data?.auto

  return (
    <Modal open={open} onCancel={onClose} title="任务设置" width={720} footer={null}>
      <div className="space-y-4 py-2 text-sm">
        <section className="space-y-3 rounded-card border border-line bg-s1 p-3" aria-label="运行节奏">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <h2 className="font-medium text-ink-1">运行节奏</h2>
              <Tag color={task.status === 'running' ? 'green' : undefined}>
                {task.status === 'running' ? '后续目标生效' : '下次执行生效'}
              </Tag>
              {!canWrite && <Tag>只读</Tag>}
            </div>
            <div className="flex flex-wrap gap-x-3 gap-y-1 font-mono text-xs text-ink-4">
              {budget && (
                <span>
                  工具 {budget.processes}/{budget.max_processes} 进程 · {budget.threads}/{budget.max_threads} 线程
                </span>
              )}
              {auto?.enabled && auto.supported && (
                <span title={`${auto.reason}${auto.last_change ? ` · ${auto.last_change}` : ''}`}>
                  自动 {auto.scale_percent}% · 负载 {auto.load_factor.toFixed(2)} · 内存 {Math.round(auto.memory_pressure * 100)}%
                </span>
              )}
              {auto && (!auto.enabled || !auto.supported) && (
                <span>{!auto.enabled ? '自动调速已停用' : '自动调速不可用'}</span>
              )}
            </div>
          </div>

          {throttleQuery.isLoading ? (
            <div className="flex h-24 items-center justify-center text-ink-4">
              <Loader2 className="mr-2 h-4 w-4 animate-spin" /> 读取运行节奏…
            </div>
          ) : throttleQuery.isError ? (
            <div className="flex items-center justify-between gap-3 rounded-ctl border border-line bg-s2 p-3">
              <span className="text-xs text-ink-4">{getErrorMessage(throttleQuery.error)}</span>
              <Button size="small" onClick={() => throttleQuery.refetch()}>重试</Button>
            </div>
          ) : form ? (
            <>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                {throttleFields.map((field) => (
                  <label key={field.key} className="min-w-0">
                    <span className="mb-1 block truncate text-xs text-ink-4" title={field.hint}>
                      {field.label}{field.hint ? ` · ${field.hint}` : ''}
                    </span>
                    <InputNumber
                      className="w-full"
                      min={field.min}
                      max={field.max}
                      precision={0}
                      value={form[field.key]}
                      disabled={!canWrite || saveMutation.isPending}
                      onChange={(value) => {
                        setDirty(true)
                        setForm((current) => current ? { ...current, [field.key]: value ?? 0 } : current)
                      }}
                    />
                  </label>
                ))}
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs text-ink-5">不中断在途进程；不改变目标、模块与授权范围。</span>
                <div className="flex gap-2">
                  <Button
                    icon={<RotateCcw className="h-3.5 w-3.5" />}
                    disabled={!canWrite || saveMutation.isPending}
                    onClick={() => saveMutation.mutate({})}
                  >
                    恢复默认
                  </Button>
                  <Button
                    type="primary"
                    icon={<Save className="h-3.5 w-3.5" />}
                    loading={saveMutation.isPending}
                    disabled={!canWrite || !dirty}
                    onClick={save}
                  >
                    保存节奏
                  </Button>
                </div>
              </div>
            </>
          ) : null}
        </section>

        <div className="grid gap-3 sm:grid-cols-2">
          {taskConfigSummary(task).map(({ label, value }) => (
            <DetailBlock key={label} label={label} value={value} />
          ))}
          <DetailBlock label="当前状态" value={getStatusLabel(task.status)} />
          <DetailBlock label="创建时间" value={formatDate(task.createdAt)} />
        </div>

        <div>
          <div className="text-xs text-muted-foreground">扫描类型</div>
          <div className="mt-1 flex flex-wrap gap-1">
            {(task.config.scanTypes || []).length === 0 ? (
              <span className="text-xs text-muted-foreground">未显式配置</span>
            ) : (
              (task.config.scanTypes || []).map((t) => (
                <Tag key={t} className={cn(TAG_SECONDARY, 'text-xs')}>
                  {scanTypeLabels[t] || t}
                </Tag>
              ))
            )}
          </div>
        </div>

        <div>
          <div className="text-xs text-muted-foreground">扫描目标</div>
          <div className="mt-1 flex flex-wrap gap-1">
            {task.targets.map((t) => (
              <Tag key={t} className="font-mono text-xs">
                {t}
              </Tag>
            ))}
          </div>
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <DetailBlock
            label="子域字典"
            value={
              task.config.subdomain_dict_id
                ? `${task.config.subdomain_dict_id} · ${task.config.subdomain_wordlist?.length ?? 0} 条`
                : '内置词表'
            }
          />
          <DetailBlock
            label="目录字典"
            value={
              task.config.dir_dict_id
                ? `${task.config.dir_dict_id} · ${task.config.dir_wordlist?.length ?? 0} 条`
                : 'spray 默认字典'
            }
          />
        </div>

        <details className="rounded-md border border-line p-3">
          <summary className="cursor-pointer text-xs text-muted-foreground">原始配置 JSON</summary>
          <pre className="mt-2 max-h-64 overflow-auto rounded bg-muted/50 p-2 font-mono text-xs">
            {JSON.stringify(task.config, null, 2)}
          </pre>
        </details>
      </div>
    </Modal>
  )
}

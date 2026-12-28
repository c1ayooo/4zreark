import { useEffect, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import {
  cruiseApi,
  type CruiseCreateRequest,
  type CruiseTask,
  type CruiseTargetPreview,
} from '@/api/cruise'
import { enterpriseApi, type EnterpriseProvider } from '@/api/enterprise'
import { projectApi } from '@/api/projects'
import { Button, Input, Modal, Select, Switch } from 'antd'
import { useToast } from '@/components/ui/use-toast'
import { RefreshCw } from 'lucide-react'

// 巡航编辑弹窗（UI-DESIGN §6.7 操作映射：编辑走既有 PUT /api/cruises/:id）。
// 自 /cruise 页的创建/编辑弹窗平移而来——本页统一计划表只承接「编辑」，
// 新建巡航仍在资产组侧发起（§6.7 空状态指引）；数字资产 / 企业深度两类
// 巡航的凭据随任务配置存储，表单语义与原页一致。

// 常用的 Cron 表达式预设
const CRON_PRESETS = [
  { label: '每天 00:00', value: '0 0 * * *' },
  { label: '每天 08:00', value: '0 8 * * *' },
  { label: '每天 12:00', value: '0 12 * * *' },
  { label: '每天 20:00', value: '0 20 * * *' },
  { label: '每周一 00:00', value: '0 0 * * 1' },
  { label: '每周一 08:00', value: '0 8 * * 1' },
  { label: '每月 1 日 00:00', value: '0 0 1 * *' },
  { label: '每小时', value: '0 * * * *' },
  { label: '每 6 小时', value: '0 */6 * * *' },
  { label: '每 12 小时', value: '0 */12 * * *' },
]

const TASK_TYPES = [
  { value: 'full', label: '全量扫描' },
  { value: 'subdomain', label: '子域名扫描' },
  { value: 'port_scan', label: '端口扫描' },
  { value: 'fingerprint', label: '指纹识别' },
  { value: 'vuln_scan', label: '漏洞扫描' },
  { value: 'dir_scan', label: '目录扫描' },
  { value: 'crawler', label: '爬虫扫描' },
]

const TARGET_TYPES = [
  { value: 'domain', label: '域名' },
  { value: 'ip', label: 'IP地址' },
  { value: 'url', label: 'URL' },
  { value: 'cidr', label: 'CIDR网段' },
]

interface CruiseEditDialogProps {
  cruise: CruiseTask
  open: boolean
  onOpenChange: (open: boolean) => void
}

export default function CruiseEditDialog({ cruise, open, onOpenChange }: CruiseEditDialogProps) {
  const { toast } = useToast()
  const [preview, setPreview] = useState<CruiseTargetPreview | null>(null)
  const [previewLoading, setPreviewLoading] = useState(false)
  const [targetsText, setTargetsText] = useState('')

  // 表单状态：打开时从行数据回填（closeDialog/openEdit 的合流）
  const [formData, setFormData] = useState<Partial<CruiseCreateRequest>>({})
  const resetForm = (c: CruiseTask) => {
    setFormData({
      name: c.name,
      description: c.description,
      project_id: c.project_id,
      kind: c.kind || 'scan',
      target_source: c.target_source || 'static',
      cron_expr: c.cron_expr,
      targets: c.targets,
      target_type: c.target_type,
      task_type: c.task_type,
      config: c.config,
      digital: c.digital
        ? {
            provider: c.digital.provider,
            username: c.digital.username ?? '',
            password: c.digital.password ?? '',
            cookie: c.digital.cookie ?? '',
            max_entities: c.digital.max_entities ?? 20,
            max_assets: c.digital.max_assets ?? 50,
            depth: c.digital.depth,
            max_nodes: c.digital.max_nodes,
          }
        : undefined,
      notify_on_complete: c.notify_on_complete,
      notify_on_vuln: c.notify_on_vuln,
    })
    setTargetsText(c.targets.join('\n'))
    setPreview(null)
  }
  useEffect(() => {
    if (open) resetForm(cruise)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, cruise.id])

  const isProjectSource = formData.target_source === 'project'
  const isDigital = formData.kind === 'digital_assets'
  const isDeep = formData.kind === 'enterprise_deep'
  const isNonScan = isDigital || isDeep
  const providers = useQuery({
    queryKey: ['enterprise-providers'],
    queryFn: () => enterpriseApi.providers(),
    enabled: open && isDigital,
  })
  const collectProvider: EnterpriseProvider | undefined = providers.data?.data?.items?.find(
    (p) => p.Name === formData.digital?.provider
  )
  const setDigital = (patch: Partial<NonNullable<CruiseCreateRequest['digital']>>) =>
    setFormData((prev) => ({ ...prev, digital: { ...prev.digital!, ...patch } }))
  const targetTypeLabel =
    TARGET_TYPES.find((t) => t.value === formData.target_type)?.label || formData.target_type

  const { data: projectsData } = useQuery({
    queryKey: ['asset-projects'],
    queryFn: () => projectApi.list(),
    enabled: open,
  })
  const projectList = projectsData?.data ?? []

  const updateMutation = useMutation({
    mutationFn: (data: Partial<CruiseCreateRequest>) => cruiseApi.updateCruise(cruise.id, data),
    onSuccess: () => {
      toast({ title: '更新成功' })
      onOpenChange(false)
    },
    onError: (error: Error) => {
      toast({ title: '更新失败', description: error.message, variant: 'destructive' })
    },
  })

  const handlePreview = async () => {
    if (!formData.project_id) {
      toast({ title: '请先选择归属资产组', variant: 'destructive' })
      return
    }
    setPreviewLoading(true)
    try {
      const result = await cruiseApi.previewTargets(
        formData.project_id,
        isNonScan ? 'digital_assets' : formData.target_type || 'domain'
      )
      setPreview(result)
    } catch (error: unknown) {
      toast({
        title: '预览失败',
        description: error instanceof Error ? error.message : '无法读取资产组资产',
        variant: 'destructive',
      })
    } finally {
      setPreviewLoading(false)
    }
  }

  const handleSubmit = () => {
    const targets = targetsText
      .split('\n')
      .map((t) => t.trim())
      .filter((t) => t)

    if (!formData.name) {
      toast({ title: '请输入名称', variant: 'destructive' })
      return
    }
    if (!formData.project_id) {
      toast({ title: '请选择归属资产组', variant: 'destructive' })
      return
    }
    if (!formData.cron_expr) {
      toast({ title: '请设置执行周期', variant: 'destructive' })
      return
    }
    if (!isProjectSource && !isNonScan && targets.length === 0) {
      toast({ title: '请输入扫描目标', variant: 'destructive' })
      return
    }
    if (isNonScan && !formData.digital?.provider) {
      toast({ title: '请选择数字资产数据源', variant: 'destructive' })
      return
    }

    updateMutation.mutate({
      ...formData,
      targets: isProjectSource || isNonScan ? [] : targets,
    })
  }

  return (
    <Modal
      open={open}
      onCancel={() => onOpenChange(false)}
      title={`编辑巡航任务 · ${cruise.name}`}
      width={672}
      footer={
        <div className="flex justify-end gap-2">
          <Button onClick={() => onOpenChange(false)}>取消</Button>
          <Button type="primary" onClick={handleSubmit} loading={updateMutation.isPending}>
            保存
          </Button>
        </div>
      }
    >
      <p className="mb-4 text-sm text-muted-foreground">
        修改定时自动扫描任务的名称、周期、目标与通知设置；变更在下一轮调度生效。
      </p>

      <div className="space-y-4">
        <div className="grid grid-cols-2 gap-4">
          <div className="space-y-2">
            <label className="text-sm font-medium">任务名称 *</label>
            <Input
              placeholder="例如：每日资产巡航"
              value={formData.name}
              onChange={(e) => setFormData({ ...formData, name: e.target.value })}
            />
          </div>
          <div className="space-y-2">
            <label className="text-sm font-medium">巡航类型</label>
            <Select
              className="w-full"
              value={formData.kind || 'scan'}
              options={[
                { value: 'scan', label: '扫描巡航' },
                { value: 'digital_assets', label: '数字资产采集' },
                { value: 'enterprise_deep', label: '企业深度采集' },
              ]}
              onChange={(value) => {
                setFormData({ ...formData, kind: value })
                setPreview(null)
              }}
            />
          </div>
        </div>

        {!isNonScan && (
          <div className="grid grid-cols-2 gap-4">
            <div className="space-y-2">
              <label className="text-sm font-medium">任务类型</label>
              <Select
                className="w-full"
                placeholder="选择任务类型"
                options={TASK_TYPES}
                value={formData.task_type}
                onChange={(value) => setFormData({ ...formData, task_type: value })}
              />
            </div>
          </div>
        )}

        <div className="grid grid-cols-2 gap-4">
          <div className="space-y-2">
            <label className="text-sm font-medium">归属资产组 *</label>
            <Select
              className="w-full"
              placeholder="选择资产组"
              value={formData.project_id ? String(formData.project_id) : undefined}
              options={projectList.map((project) => ({
                value: String(project.id),
                label: project.name,
              }))}
              onChange={(value) => {
                setFormData({ ...formData, project_id: Number(value) })
                setPreview(null)
              }}
            />
          </div>
          <div className="space-y-2">
            <label className="text-sm font-medium">目标来源</label>
            <Select
              className="w-full"
              placeholder="选择目标来源"
              disabled={isNonScan}
              value={isNonScan ? 'project' : formData.target_source || 'static'}
              options={[
                { value: 'static', label: '固定目标列表' },
                { value: 'project', label: '资产组整体资产（自动派生）' },
              ]}
              onChange={(value) => {
                setFormData({
                  ...formData,
                  target_source: value as 'static' | 'project',
                })
                setPreview(null)
              }}
            />
          </div>
        </div>

        <div className="space-y-2">
          <label className="text-sm font-medium">描述</label>
          <Input
            placeholder="任务描述（可选）"
            value={formData.description}
            onChange={(e) => setFormData({ ...formData, description: e.target.value })}
          />
        </div>

        <div className="grid grid-cols-2 gap-4">
          <div className="space-y-2">
            <label className="text-sm font-medium">执行周期 *</label>
            <Select
              className="w-full"
              placeholder="选择执行周期"
              options={CRON_PRESETS}
              value={formData.cron_expr}
              onChange={(value) => setFormData({ ...formData, cron_expr: value })}
            />
            <div className="text-xs text-muted-foreground">
              当前: <code className="rounded bg-muted px-1">{formData.cron_expr}</code>
            </div>
          </div>
          <div className="space-y-2">
            <label className="text-sm font-medium">目标类型</label>
            {isNonScan ? (
              <Select
                className="w-full"
                value={formData.digital?.provider}
                options={(providers.data?.data?.items ?? [])
                  .filter((p) => p.Available)
                  .map((p) => ({ value: p.Name, label: p.Label }))}
                onChange={(value) => setDigital({ provider: value })}
              />
            ) : (
              <>
                <Select
                  className="w-full"
                  placeholder="选择目标类型"
                  options={TARGET_TYPES}
                  value={formData.target_type}
                  onChange={(value) => {
                    setFormData({ ...formData, target_type: value })
                    setPreview(null)
                  }}
                />
                {isProjectSource && (
                  <div className="text-xs text-muted-foreground">
                    派生维度：域名会归并到根域，IP / URL / CIDR 会去重
                  </div>
                )}
              </>
            )}
          </div>
        </div>

        {isNonScan ? (
          <div className="space-y-3 rounded-md border bg-muted/30 p-3">
            <div className="flex items-start justify-between gap-3">
              <div>
                <div className="text-sm font-medium">
                  {isDeep ? '按资产组企业线索周期深度采集（子公司树）' : '按资产组企业线索周期采集'}
                </div>
                <div className="text-xs text-muted-foreground">
                  {isDeep
                    ? '每次执行遍历资产组企业线索，逐个错峰启动 BFS 子公司树展开（分支/投资/集团成员 + 数字资产顺带）；任务进度在采集目标页「企业」页签查看。'
                    : '每次执行遍历资产组企业线索，从数据源拉取 APP / 小程序 / 公众号 / 新媒体；diff 后只把新增上榜送进数字资产候选池，确认后才落名单。'}
                </div>
              </div>
              <Button
                size="small"
                onClick={handlePreview}
                loading={previewLoading}
                icon={<RefreshCw className="h-4 w-4" />}
              >
                预览
              </Button>
            </div>
            {preview && (
              <div className="space-y-2">
                <div className="text-xs text-muted-foreground">
                  共 {preview.total} 家企业线索（每次执行取前 {formData.digital?.max_entities ?? (isDeep ? 10 : 20)} 家）
                </div>
                {preview.targets.length === 0 ? (
                  <div className="rounded bg-background p-2 text-xs text-muted-foreground">
                    资产组还没有企业线索，请先到「企业测绘」录入或采集
                  </div>
                ) : (
                  <div className="max-h-32 overflow-y-auto rounded bg-background p-2 text-xs">
                    {preview.targets.slice(0, 50).map((target) => (
                      <div key={target} className="truncate">
                        {target}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
            <div className="grid grid-cols-3 gap-3">
              <div className="space-y-2">
                <label className="text-xs font-medium">数据源</label>
                <Select
                  className="w-full"
                  value={formData.digital?.provider}
                  options={(providers.data?.data?.items ?? [])
                    .filter((p) => p.Available)
                    .map((p) => ({ value: p.Name, label: p.Label }))}
                  onChange={(value) => setDigital({ provider: value })}
                />
              </div>
              {isDeep ? (
                <>
                  <div className="space-y-2">
                    <label className="text-xs font-medium">展开深度（1–2）</label>
                    <Input
                      type="number"
                      min={1}
                      max={2}
                      value={formData.digital?.depth}
                      onChange={(e) => setDigital({ depth: Number(e.target.value) || 1 })}
                    />
                  </div>
                  <div className="space-y-2">
                    <label className="text-xs font-medium">单次节点上限（≤50）</label>
                    <Input
                      type="number"
                      min={1}
                      max={50}
                      value={formData.digital?.max_nodes}
                      onChange={(e) => setDigital({ max_nodes: Number(e.target.value) || 20 })}
                    />
                  </div>
                </>
              ) : (
                <>
                  <div className="space-y-2">
                    <label className="text-xs font-medium">单次企业数上限（≤50）</label>
                    <Input
                      type="number"
                      min={1}
                      max={50}
                      value={formData.digital?.max_entities}
                      onChange={(e) => setDigital({ max_entities: Number(e.target.value) || 20 })}
                    />
                  </div>
                  <div className="space-y-2">
                    <label className="text-xs font-medium">单企业资产上限（≤200）</label>
                    <Input
                      type="number"
                      min={1}
                      max={200}
                      value={formData.digital?.max_assets}
                      onChange={(e) => setDigital({ max_assets: Number(e.target.value) || 50 })}
                    />
                  </div>
                </>
              )}
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-2">
                <label className="text-xs font-medium">账号（账号类数据源）</label>
                <Input
                  value={formData.digital?.username ?? ''}
                  onChange={(e) => setDigital({ username: e.target.value })}
                />
              </div>
              <div className="space-y-2">
                <label className="text-xs font-medium">密码</label>
                <Input
                  type="password"
                  value={formData.digital?.password ?? ''}
                  onChange={(e) => setDigital({ password: e.target.value })}
                />
              </div>
            </div>
            <div className="text-xs text-muted-foreground">
              {collectProvider?.Hint ?? '当前仅小蓝本提供数字资产字段'}
              ；定时执行没有请求上下文，凭据随任务配置存储，请确认敏感信息可接受。
            </div>
          </div>
        ) : isProjectSource ? (
          <div className="space-y-3 rounded-md border bg-muted/30 p-3">
            <div className="flex items-start justify-between gap-3">
              <div>
                <div className="text-sm font-medium">执行时自动派生</div>
                <div className="text-xs text-muted-foreground">
                  每次执行都会重新读取该资产组的种子、站点、原始记录和任务结果，按「
                  {targetTypeLabel}」归并去重后生成扫描目标。
                </div>
              </div>
              <Button
                size="small"
                onClick={handlePreview}
                loading={previewLoading}
                icon={<RefreshCw className="h-4 w-4" />}
              >
                预览
              </Button>
            </div>
            {preview && (
              <div className="space-y-2">
                <div className="text-xs text-muted-foreground">
                  共派生 {preview.total} 个{targetTypeLabel}
                  {preview.truncated && `，执行时取前 ${preview.targets.length} 个`}
                </div>
                {preview.targets.length === 0 ? (
                  <div className="rounded bg-background p-2 text-xs text-muted-foreground">
                    资产组里还没有可用的{targetTypeLabel}资产
                  </div>
                ) : (
                  <div className="max-h-40 overflow-y-auto rounded bg-background p-2 font-mono text-xs">
                    {preview.targets.slice(0, 50).map((target) => (
                      <div key={target} className="truncate">
                        {target}
                      </div>
                    ))}
                    {preview.targets.length > 50 && (
                      <div className="pt-1 text-muted-foreground">
                        ... 还有 {preview.targets.length - 50} 个
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>
        ) : (
          <div className="space-y-2">
            <label className="text-sm font-medium">扫描目标 *</label>
            <Input.TextArea
              placeholder={'每行一个目标，例如：\nexample.com\n192.168.1.1\n10.0.0.0/24'}
              rows={6}
              value={targetsText}
              onChange={(e) => setTargetsText(e.target.value)}
            />
            <div className="text-xs text-muted-foreground">
              已输入 {targetsText.split('\n').filter((t) => t.trim()).length} 个目标
            </div>
          </div>
        )}

        <div className="space-y-3">
          <label className="text-sm font-medium">通知设置</label>
          <div className="flex items-center space-x-6">
            <div className="flex items-center space-x-2">
              <Switch
                checked={!!formData.notify_on_complete}
                onChange={(checked) => setFormData({ ...formData, notify_on_complete: checked })}
              />
              <label className="text-sm font-normal">完成时通知</label>
            </div>
            <div className="flex items-center space-x-2">
              <Switch
                checked={!!formData.notify_on_vuln}
                onChange={(checked) => setFormData({ ...formData, notify_on_vuln: checked })}
              />
              <label className="text-sm font-normal">发现漏洞时通知</label>
            </div>
          </div>
        </div>
      </div>
    </Modal>
  )
}

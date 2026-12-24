import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button, Card, Input, Tag } from 'antd'
import { useToast } from '@/components/ui/use-toast'
import { toolRuntimeApi, type ToolRuntimeStatus } from '@/api/tools'
import RuntimeToolRow from '@/components/tools/RuntimeToolRow'
import InstalledToolsCard from '@/components/tools/InstalledToolsCard'
import { Loader2, RefreshCw, RotateCcw, Download, Gauge, CheckCircle2, XCircle, AlertTriangle } from 'lucide-react'

// 四态必须一眼可辨：之前 missing 落到 default 分支的灰色 Tag「未安装」，
// 和正文灰色小字混在一起，看不出到底装没装。
const statusBadge = (st: ToolRuntimeStatus['status']) => {
  switch (st) {
    case 'ok':
      return (
        <Tag className="inline-flex items-center gap-1 border-transparent bg-emerald-600 text-white">
          <CheckCircle2 className="h-3 w-3" /> 已安装
        </Tag>
      )
    case 'stale':
      return (
        <Tag className="inline-flex items-center gap-1 border-transparent bg-amber-600 text-white">
          <AlertTriangle className="h-3 w-3" /> 已安装 · 有新版本
        </Tag>
      )
    case 'missing':
      return (
        <Tag className="inline-flex items-center gap-1 border-transparent bg-rose-600 text-white">
          <XCircle className="h-3 w-3" /> 未安装
        </Tag>
      )
    case 'needs_review':
      return (
        <Tag className="inline-flex items-center gap-1 border-transparent bg-orange-600 text-white">
          <AlertTriangle className="h-3 w-3" /> 需人工确认
        </Tag>
      )
    default:
      return <Tag>状态未知</Tag>
  }
}

function ToolRow({ tool }: { tool: ToolRuntimeStatus }) {
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const [pin, setPin] = useState(tool.pinned_version || '')
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['tool-runtime'] })

  const check = useMutation({
    mutationFn: () => toolRuntimeApi.check(tool.name),
    onSuccess: (st) => {
      toast({ title: `${tool.name} 最新版本 ${st.latest_version || '未知'}` })
      refresh()
    },
    onError: (e: Error) => toast({ title: '检查失败', description: e.message, variant: 'destructive' }),
  })
  const update = useMutation({
    mutationFn: () => toolRuntimeApi.update(tool.name),
    onSuccess: (st) => {
      toast({ title: `${tool.name} 已更新到 ${st.installed_version}` })
      refresh()
    },
    onError: (e: Error) => toast({ title: '更新失败', description: e.message, variant: 'destructive' }),
  })
  const rollback = useMutation({
    mutationFn: () => toolRuntimeApi.rollback(tool.name),
    onSuccess: (st) => {
      toast({ title: `${tool.name} 已回滚到 ${st.installed_version}` })
      refresh()
    },
    onError: (e: Error) => toast({ title: '回滚失败', description: e.message, variant: 'destructive' }),
  })
  const savePin = useMutation({
    mutationFn: () => toolRuntimeApi.setSettings(tool.name, { pinned_version: pin }),
    onSuccess: () => {
      toast({ title: '版本钉住已保存' })
      refresh()
    },
    onError: (e: Error) => toast({ title: '保存失败', description: e.message, variant: 'destructive' }),
  })

  const busy = check.isPending || update.isPending || rollback.isPending || savePin.isPending

  return (
    <div className="grid gap-2 rounded-md border p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{tool.name}</span>
        {statusBadge(tool.status)}
        <span className="text-xs text-muted-foreground">{tool.description}</span>
        {tool.status_note && (
          <span className="text-xs text-destructive">{tool.status_note}</span>
        )}
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
        <span>
          已装{' '}
          <span className={tool.installed_version || tool.disk_version ? 'text-foreground' : 'font-medium text-rose-600'}>
            {tool.installed_version || tool.disk_version || '未安装'}
          </span>
        </span>
        <span>上游 <span className="text-foreground">{tool.latest_version || '—'}</span></span>
        <span>
          {tool.in_project === false && <Tag color="orange">环境外部</Tag>}
          {tool.managed ? '托管' : tool.source === 'system' ? '系统 PATH' : 'vendored/PATH'}
          {tool.path ? ` · ${tool.path}` : ''}
        </span>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button
          size="small"
          icon={<RefreshCw className="h-3 w-3" />}
          loading={check.isPending}
          disabled={busy}
          onClick={() => check.mutate()}
        >
          检查
        </Button>
        <Button
          size="small"
          icon={<Download className="h-3 w-3" />}
          loading={update.isPending}
          disabled={busy}
          onClick={() => update.mutate()}
        >
          安装/更新
        </Button>
        <Button
          size="small"
          icon={<RotateCcw className="h-3 w-3" />}
          loading={rollback.isPending}
          disabled={busy}
          onClick={() => rollback.mutate()}
        >
          回滚
        </Button>
        <div className="flex items-center gap-1">
          <Input
            className="h-7 w-28 text-xs"
            placeholder="钉住版本"
            value={pin}
            onChange={(e) => setPin(e.target.value)}
          />
          <Button size="small" type="text" disabled={busy} onClick={() => savePin.mutate()}>钉住</Button>
        </div>
      </div>
    </div>
  )
}

function EngineUsageCard() {
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const [limits, setLimits] = useState<Record<string, number>>({})
  const usage = useQuery({ queryKey: ['engine-usage'], queryFn: () => toolRuntimeApi.engineUsage() })

  const save = useMutation({
    mutationFn: () => toolRuntimeApi.setEngineLimits(limits),
    onSuccess: () => {
      toast({ title: '限额已保存' })
      queryClient.invalidateQueries({ queryKey: ['engine-usage'] })
    },
    onError: (e: Error) => toast({ title: '保存失败', description: e.message, variant: 'destructive' }),
  })

  if (usage.isLoading) {
    return <p className="text-sm text-muted-foreground flex items-center gap-2"><Loader2 className="h-3 w-3 animate-spin" /> 加载引擎额度…</p>
  }
  if (!usage.data?.available) {
    return <p className="text-sm text-muted-foreground">引擎额度记账需要在控制面（master）上查询。</p>
  }

  const engines = Object.keys(usage.data.limits ?? {})
  const today = usage.data.today ?? {}

  return (
    <div className="grid gap-3">
      <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
        {engines.map((e) => {
          const limit = usage.data?.limits?.[e] ?? 0
          const used = today[e] ?? 0
          const pct = limit > 0 ? Math.min(100, Math.round((used / limit) * 100)) : 0
          return (
            <div key={e} className="rounded-md border p-3">
              <div className="flex items-center justify-between">
                <span className="text-sm font-medium">{e}</span>
                <span className="text-xs text-muted-foreground">{used}/{limit > 0 ? limit : '∞'}</span>
              </div>
              {limit > 0 && (
                <div className="mt-2 h-1.5 rounded-full bg-muted">
                  <div
                    className={`h-1.5 rounded-full ${pct >= 90 ? 'bg-destructive' : pct >= 60 ? 'bg-amber-500' : 'bg-emerald-500'}`}
                    style={{ width: `${pct}%` }}
                  />
                </div>
              )}
            </div>
          )
        })}
      </div>
      <div className="flex flex-wrap items-end gap-2">
        {engines.map((e) => (
          <label key={e} className="flex items-center gap-1 text-xs">
            {e}
            <Input
              className="h-7 w-20 text-xs"
              type="number"
              value={limits[e] ?? usage.data?.limits?.[e] ?? 60}
              onChange={(ev) => setLimits((prev) => ({ ...prev, [e]: Number(ev.target.value) }))}
            />
          </label>
        ))}
        <Button size="small" loading={save.isPending} onClick={() => save.mutate()}>
          保存限额
        </Button>
      </div>
    </div>
  )
}

export function ToolRuntimePanel() {
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const refreshOverview = () => queryClient.invalidateQueries({ queryKey: ['tool-runtime'] })
  const overview = useQuery({
    queryKey: ['tool-runtime'],
    queryFn: () => toolRuntimeApi.list(),
  })
  // PoC 引擎（内置 neutron 进程内引擎）摘要：与 /nuclei/runtime/status 同形状的子集，
  // 只做展示，没有安装/更新动作。
  const nuclei = overview.data?.nuclei
  const browserUpd = useMutation({
    mutationFn: () => toolRuntimeApi.updateBrowser(),
    onSuccess: () => {
      toast({ title: '自带浏览器已更新' })
      refreshOverview()
    },
    onError: (e: Error) => toast({ title: '浏览器更新失败', description: e.message, variant: 'destructive' }),
  })

  // 总览口径：受管工具 + 内置 PoC 引擎 + 自带浏览器全部计入分母；
  // 同时区分「项目内部安装」与「系统 PATH 上的环境外部副本」。
  // PoC 引擎为进程内内置，恒属「项目内部」，不存在环境外部副本。
  const tools = overview.data?.tools ?? []
  const browserRow = overview.data?.browser
  const allTools = [
    ...tools.map((t) => ({
      name: t.name,
      installed: t.status !== 'missing',
      inProject: t.in_project !== false,
    })),
    { name: 'nuclei', installed: !!nuclei?.binary_exists, inProject: true },
    ...(browserRow
      ? [{ name: 'browser', installed: !!browserRow.installed, inProject: browserRow.source !== 'system' }]
      : []),
  ]
  const totalCount = allTools.length
  const installedCount = allTools.filter((t) => t.installed).length
  const projectCount = allTools.filter((t) => t.installed && t.inProject).length
  const externalCount = allTools.filter((t) => t.installed && !t.inProject).length
  const missingNames = allTools.filter((t) => !t.installed).map((t) => t.name)

  return (
    <div className="space-y-6">
      <InstalledToolsCard onChanged={refreshOverview} />

      <Card
        title={
          <div className="flex flex-col gap-1">
            <span>扫描工具运行时</span>
            <span className="text-xs font-normal leading-relaxed text-muted-foreground">
              5 个受管工具（gogo / spray / katana / httpx / rem）的版本与更新管理：下载校验 checksums、换版前跑
              flag 探针（上游改名会被拦下）、旧版本保留一键回滚。PoC 引擎为内置 neutron 进程内引擎，无需安装更新；
              自带浏览器由独立运行时管理。它们与受管工具一并计入下方总数。
              只有装进项目内部目录的二进制算平台自身工具；系统 PATH 上的副本标为「环境外部」，自动补装会下载到项目目录。
            </span>
          </div>
        }
      >
        <div className="grid gap-3">
          {overview.isLoading && (
            <p className="text-sm text-muted-foreground flex items-center gap-2">
              <Loader2 className="h-3 w-3 animate-spin" /> 加载工具状态…
            </p>
          )}
          {tools.length > 0 && (
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 rounded-md border bg-muted/40 px-3 py-2 text-sm">
              <span className="flex items-center gap-1.5">
                {missingNames.length === 0 ? (
                  <CheckCircle2 className="h-4 w-4 text-emerald-600" />
                ) : (
                  <XCircle className="h-4 w-4 text-rose-600" />
                )}
                已安装 <span className="font-semibold text-foreground">{installedCount}</span> / {totalCount}
                <span className="text-xs text-muted-foreground">（项目内 {projectCount} · 环境外部 {externalCount}）</span>
              </span>
              {missingNames.length > 0 ? (
                <span className="text-xs text-rose-600">
                  未安装：<span className="font-mono">{missingNames.join('、')}</span>（受管工具点对应行「安装/更新」，browser 点「更新」）
                </span>
              ) : (
                <span className="text-xs text-muted-foreground">全部就绪</span>
              )}
            </div>
          )}
          {overview.data?.tools?.map((t) => <ToolRow key={t.name} tool={t} />)}
          {/* PoC 引擎：内置 neutron 进程内引擎，只展示状态，没有安装/更新动作 */}
          <div className="grid gap-2 rounded-md border p-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-medium">PoC 引擎</span>
              <Tag className="inline-flex items-center gap-1 border-transparent bg-emerald-600 text-white">
                <CheckCircle2 className="h-3 w-3" /> 内置
              </Tag>
              <span className="text-xs text-muted-foreground">
                内置 neutron 进程内引擎，无需下载二进制，也没有检查更新 / 更新流程。
              </span>
            </div>
            {overview.isLoading ? (
              <p className="text-xs text-muted-foreground">加载引擎状态…</p>
            ) : overview.isError ? (
              <div className="flex flex-wrap items-center gap-2 text-xs text-destructive">
                <span>PoC 引擎状态读取失败，模板数量暂不可用。</span>
                <Button size="small" type="link" onClick={() => overview.refetch()}>重试</Button>
              </div>
            ) : (
              <>
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
                  <span>
                    模板数量 <span className="font-mono text-foreground">{nuclei ? nuclei.template_count : '—'}</span> 个
                  </span>
                  <span>模板来自模板仓同步，扫描前自动物化</span>
                </div>
                {nuclei?.warnings?.length ? (
                  <div className="text-xs text-amber-600">{nuclei.warnings.join('；')}</div>
                ) : null}
              </>
            )}
          </div>
          {overview.data?.browser && (
            <RuntimeToolRow
              name="browser"
              description="Chromium（报告渲染 / SPA 爬虫 / 扫码登录 / 小蓝本签名通道）"
              installed={overview.data.browser.installed}
              version={overview.data.browser.version}
              detail={`${overview.data.browser.source === 'system' ? '系统安装' : '自带下载'}${overview.data.browser.revision ? ` · revision ${overview.data.browser.revision}` : ''} · ${overview.data.browser.path}`}
              updateAvailable={overview.data.browser.update_available}
              updateBusy={browserUpd.isPending}
              onUpdate={() => browserUpd.mutate()}
              note={overview.data.browser.note}
            />
          )}
        </div>
      </Card>

      <Card
        title={
          <div className="flex flex-col gap-1">
            <span className="flex items-center gap-2">
              <Gauge className="h-4 w-4" /> 测绘引擎每日额度
            </span>
            <span className="text-xs font-normal leading-relaxed text-muted-foreground">
              按天记账：任务创建时按余额收紧单任务上限，master 侧种子反查查询前查余额，worker 实际消耗随任务完成上报。
              worker 崩溃会少记——这是防超烧的保护性记账，不是审计。0 或负数表示不限。
            </span>
          </div>
        }
      >
        <EngineUsageCard />
      </Card>
    </div>
  )
}

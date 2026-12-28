import { useCallback, useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Alert, Button, Card, Input, InputNumber, Modal, Space, Switch, Table, Tag, Tooltip } from 'antd'
import { CheckCircle2, Gauge, History, Loader2, RefreshCw, Save } from 'lucide-react'
import { useToast } from '@/components/ui/use-toast'
import {
  toolRuntimeApi,
  toolsApi,
  type NucleiRuntimeStatus,
  type ToolRuntimeStatus,
  type ToolUpdateRecord,
  type ToolsRuntimeOverview,
  type BrowserRuntimeStatus,
} from '@/api/tools'
import RuntimeToolRow from '@/components/tools/RuntimeToolRow'
import InstalledToolsCard from '@/components/tools/InstalledToolsCard'

// 更新策略面板：gogo/spray/katana/rem 托管工具的自动更新开关 / 检查间隔 /
// 版本锁定，以及检查/更新/回滚/历史操作。PoC 引擎为内置 neutron 进程内引擎，
// 只展示状态（模板数量与来源），没有安装/更新动作；自带浏览器单独更新；
// 底部附测绘引擎每日额度（原设置页运行时区的能力，撤下后收进本页签）。
// 后端语义：auto_update 默认开、间隔默认 24h；pin 非空时 Update 固定装该版本。

interface StrategyDraft {
  auto: boolean
  hours: number
  pin: string
}

const STATUS_META: Record<ToolRuntimeStatus['status'], { color: string; label: string }> = {
  ok: { color: 'success', label: '正常' },
  stale: { color: 'warning', label: '有更新' },
  missing: { color: 'error', label: '未安装' },
  needs_review: { color: 'warning', label: '需复核' },
}

// rem 的反向转发依赖 fork 补丁（官方上游数据面不通）。fork release（c1ayooo/rem）
// 已携带全部补丁，下载/更新走 fork；自动更新仍默认关——节点隧道升错版本影响面大，
// 跑过平台换装判定（TestRemReverseForwardVerdict）后再在界面开启。
const TOOL_HINTS: Record<string, string> = {
  rem: 'rem 走 c1ayooo/rem fork release（含反向转发修复补丁）。自动更新默认关，验证通过后可开启。',
}

// 测绘引擎每日限额卡：GET /governance/engine-usage 读当日用量与限额，
// PUT /governance/engine-usage/limits 保存（设置页运行时页签撤下后，能力由
// 工具箱「更新策略」页签承载）。
// 与历史实现的差异：限额输入框在数据加载后就地初始化，保存时提交全部引擎的当前值，
// 避免未编辑过的引擎以缺省 60 覆盖线上值。
function EngineLimitsCard() {
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const [limits, setLimits] = useState<Record<string, number>>({})
  const usage = useQuery({ queryKey: ['engine-usage'], queryFn: toolRuntimeApi.engineUsage })

  // 用量返回后就地灌入当前限额，输入框全部受控
  useEffect(() => {
    if (usage.data?.limits) setLimits(usage.data.limits)
  }, [usage.data?.limits])

  const save = useMutation({
    mutationFn: () => toolRuntimeApi.setEngineLimits(limits),
    onSuccess: () => {
      toast({ title: '限额已保存' })
      queryClient.invalidateQueries({ queryKey: ['engine-usage'] })
    },
    onError: (e: Error) => {
      toast({ title: e?.message || '保存失败', variant: 'destructive' })
    },
  })

  if (usage.isLoading) {
    return (
      <p className="flex items-center gap-2 text-sm text-muted-foreground">
        <Loader2 className="h-3 w-3 animate-spin" /> 加载引擎额度…
      </p>
    )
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
              min={0}
              value={limits[e] ?? 0}
              onChange={(ev) => setLimits((prev) => ({ ...prev, [e]: Math.max(0, Number(ev.target.value) || 0) }))}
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

export default function ToolUpdatePanel() {
  const { toast } = useToast()
  const [overview, setOverview] = useState<ToolsRuntimeOverview | null>(null)
  const [nuclei, setNuclei] = useState<NucleiRuntimeStatus | null>(null)
  const [nucleiError, setNucleiError] = useState(false)
  const [browser, setBrowser] = useState<BrowserRuntimeStatus | null>(null)
  const [browserBusy, setBrowserBusy] = useState(false)
  const [loading, setLoading] = useState(false)

  // 每个工具一份未保存的策略草稿，行内直接改、点保存才提交
  const [drafts, setDrafts] = useState<Record<string, StrategyDraft>>({})
  const [saving, setSaving] = useState('')
  const [rowBusy, setRowBusy] = useState('')

  const [historyTool, setHistoryTool] = useState('')
  const [history, setHistory] = useState<ToolUpdateRecord[]>([])
  const [historyOpen, setHistoryOpen] = useState(false)
  const [historyBusy, setHistoryBusy] = useState(false)

  const applyOverview = useCallback((data: ToolsRuntimeOverview) => {
    setOverview(data)
    setDrafts((prev) => {
      const next = { ...prev }
      for (const t of data.tools) {
        if (!next[t.name]) {
          next[t.name] = { auto: t.auto_update, hours: t.check_interval_hours || 24, pin: t.pinned_version || '' }
        }
      }
      return next
    })
  }, [])

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [data, nuc] = await Promise.all([
        toolRuntimeApi.list(),
        toolsApi.nucleiRuntimeStatus().then((s) => ({ ok: true as const, s })).catch(() => ({ ok: false as const })),
      ])
      setBrowser(data.browser || null)
      applyOverview(data)
      setNuclei(nuc.ok ? nuc.s : null)
      setNucleiError(!nuc.ok)
    } catch (e) {
      toast({ title: (e as Error)?.message || '读取工具运行时失败', variant: 'destructive' })
    } finally {
      setLoading(false)
    }
  }, [applyOverview, toast])

  useEffect(() => {
    load()
  }, [load])

  const patchDraft = (name: string, patch: Partial<StrategyDraft>) => {
    setDrafts((prev) => ({ ...prev, [name]: { ...prev[name], ...patch } }))
  }

  const saveStrategy = async (name: string) => {
    const d = drafts[name]
    if (!d) return
    setSaving(name)
    try {
      const st = await toolRuntimeApi.setSettings(name, {
        auto_update: d.auto,
        check_interval_hours: Math.max(1, Math.min(720, d.hours || 24)),
        pinned_version: d.pin.trim(),
      })
      setOverview((prev) => prev ? { ...prev, tools: prev.tools.map((t) => t.name === name ? st : t) } : prev)
      toast({ title: `${name} 更新策略已保存` })
    } catch (e) {
      toast({ title: (e as Error)?.message || '保存失败', variant: 'destructive' })
    } finally {
      setSaving('')
    }
  }

  const updateBrowser = async () => {
    setBrowserBusy(true)
    try {
      const st = await toolRuntimeApi.updateBrowser()
      setBrowser(st)
      toast({ title: '自带浏览器已更新' })
    } catch (e) {
      toast({ title: (e as Error)?.message || '浏览器更新失败', variant: 'destructive' })
    } finally {
      setBrowserBusy(false)
    }
  }

  const runAction = async (name: string, action: 'check' | 'update' | 'rollback') => {
    setRowBusy(name + action)
    try {
      const st = action === 'check'
        ? await toolRuntimeApi.check(name)
        : action === 'update'
          ? await toolRuntimeApi.update(name)
          : await toolRuntimeApi.rollback(name)
      setOverview((prev) => prev ? { ...prev, tools: prev.tools.map((t) => t.name === name ? st : t) } : prev)
      setDrafts((prev) => ({
        ...prev,
        [name]: { auto: st.auto_update, hours: st.check_interval_hours || 24, pin: st.pinned_version || '' },
      }))
      toast({
        title: action === 'check'
          ? `${name} 已检查：最新 ${st.latest_version || '未知'}`
          : action === 'update'
            ? `${name} 已更新到 ${st.installed_version || '最新'}`
            : `${name} 已回滚到 ${st.installed_version || '上一版'}`,
      })
    } catch (e) {
      toast({ title: (e as Error)?.message || `${name} ${action} 失败`, variant: 'destructive' })
    } finally {
      setRowBusy('')
    }
  }

  const openHistory = async (name: string) => {
    setHistoryTool(name)
    setHistoryOpen(true)
    setHistoryBusy(true)
    try {
      setHistory(await toolRuntimeApi.history(name))
    } catch (e) {
      toast({ title: (e as Error)?.message || '读取历史失败', variant: 'destructive' })
    } finally {
      setHistoryBusy(false)
    }
  }


  const columns = useMemo(() => [
    {
      title: '工具',
      width: 180,
      render: (_: unknown, t: ToolRuntimeStatus) => (
        <div>
          <div className="font-medium">{t.name}</div>
          <div className="text-xs text-muted-foreground">{t.description}</div>
        </div>
      ),
    },
    {
      title: '已装版本',
      width: 130,
      render: (_: unknown, t: ToolRuntimeStatus) => (
        <Space size={4}>
          <span className="font-mono text-xs">{t.installed_version || t.disk_version || '未安装'}</span>
          {t.pinned_version && <Tooltip title={`版本已锁定在 ${t.pinned_version}`}><Tag color="geekblue">锁</Tag></Tooltip>}
        </Space>
      ),
    },
    {
      title: '上游最新',
      width: 130,
      render: (_: unknown, t: ToolRuntimeStatus) => (
        <Space size={4}>
          <span className="font-mono text-xs">{t.latest_version || '未检查'}</span>
          {t.update_available && <Tag color="orange">可更新</Tag>}
        </Space>
      ),
    },
    {
      title: '状态',
      width: 100,
      render: (_: unknown, t: ToolRuntimeStatus) => {
        const meta = STATUS_META[t.status] || { color: 'default', label: t.status }
        return (
          <Space size={4} wrap>
            <Tooltip title={t.status_note}><Tag color={meta.color}>{meta.label}</Tag></Tooltip>
            {t.in_project === false && (
              <Tooltip title="当前使用环境外部工具，平台内置目录未安装；自动补装会装到内置目录">
                <Tag color="orange">外部</Tag>
              </Tooltip>
            )}
          </Space>
        )
      },
    },
    {
      title: '更新策略',
      render: (_: unknown, t: ToolRuntimeStatus) => {
        const d = drafts[t.name]
        if (!d) return null
        return (
          <div className="space-y-1">
            <Space size={8} wrap>
              <Tooltip title="开启后按检查间隔自动升级（只升不降，换版前过 flag 探针，失败保持旧版）">
                <Space size={6}><Switch size="small" checked={d.auto} onChange={(v) => patchDraft(t.name, { auto: v })} /><span className="text-xs">自动更新</span></Space>
              </Tooltip>
              <Space size={4}>
                <span className="text-xs text-muted-foreground">间隔</span>
                <InputNumber
                  size="small"
                  min={1}
                  max={720}
                  value={d.hours}
                  disabled={!d.auto}
                  onChange={(v) => patchDraft(t.name, { hours: Number(v) || 24 })}
                  addonAfter="h"
                  style={{ width: 96 }}
                />
              </Space>
              <Tooltip title="锁定版本后不再自动升级，更新操作也固定安装该版本；留空跟随最新">
                <Input
                  size="small"
                  placeholder="锁定版本（空=跟随最新）"
                  value={d.pin}
                  onChange={(e) => patchDraft(t.name, { pin: e.target.value })}
                  style={{ width: 176 }}
                />
              </Tooltip>
              <Button
                size="small"
                icon={<Save className="h-3.5 w-3.5" />}
                loading={saving === t.name}
                onClick={() => saveStrategy(t.name)}
              >
                保存
              </Button>
            </Space>
            {TOOL_HINTS[t.name] && (
              <div className="text-xs text-amber-600">{TOOL_HINTS[t.name]}</div>
            )}
          </div>
        )
      },
    },
    {
      title: '操作',
      width: 250,
      render: (_: unknown, t: ToolRuntimeStatus) => (
        <Space size={4} wrap>
          <Button size="small" loading={rowBusy === t.name + 'check'} onClick={() => runAction(t.name, 'check')}>检查</Button>
          <Button size="small" type="primary" loading={rowBusy === t.name + 'update'} onClick={() => runAction(t.name, 'update')}>更新</Button>
          <Button size="small" loading={rowBusy === t.name + 'rollback'} onClick={() => runAction(t.name, 'rollback')}>回滚</Button>
          <Button size="small" icon={<History className="h-3.5 w-3.5" />} onClick={() => openHistory(t.name)}>历史</Button>
        </Space>
      ),
    },
  // eslint-disable-next-line react-hooks/exhaustive-deps
  ], [drafts, saving, rowBusy])

  const tools = overview?.tools || []
  const updateCount = tools.filter((t) => t.update_available).length

  return (
    <div className="space-y-4">
      <InstalledToolsCard onChanged={load} />

      <Card
        title="托管工具更新策略"
        extra={
          <Space>
            {updateCount > 0 && <Tag color="orange">{updateCount} 个工具可更新</Tag>}
            <Button icon={<RefreshCw className="h-4 w-4" />} onClick={load} loading={loading}>刷新</Button>
          </Space>
        }
      >
        {tools.length === 0 && !loading && (
          <Alert type="info" showIcon message="尚未读到托管工具状态：worker/无库模式下只展示本地磁盘工具。" />
        )}
        <Table
          rowKey="name"
          size="middle"
          loading={loading}
          pagination={false}
          dataSource={tools}
          columns={columns as never}
        />
        <p className="mt-3 text-xs text-muted-foreground">
          自动更新为全局默认开启，按各工具间隔到期检查 GitHub releases（直连失败自动走镜像）。换版前会校验 sha256
          并探测我们使用的命令行 flag 是否仍在，上游改版会被拦下保持旧版；每次变更可在「历史」中回滚。
          worker 节点按 master 的清单（sha256）自动跟进，无需逐台更新。
        </p>
      </Card>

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
        {nucleiError && !loading ? (
          <div className="flex flex-wrap items-center gap-2 text-xs text-destructive">
            <span>PoC 引擎状态读取失败，模板数量暂不可用。</span>
            <Button size="small" type="link" icon={<RefreshCw className="h-3 w-3" />} onClick={load}>
              重试
            </Button>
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

      <RuntimeToolRow
        name="browser"
        description="Chromium（报告渲染 / SPA 爬虫 / 扫码登录 / 小蓝本签名通道）"
        installed={!!browser?.installed}
        version={browser?.version}
        detail={`${browser?.source === 'system' ? '系统安装' : '自带下载'}${browser?.revision ? ` · revision ${browser.revision}` : ''} · ${browser?.path || ''}`}
        updateAvailable={browser?.update_available}
        updateBusy={browserBusy}
        onUpdate={updateBrowser}
        note={browser?.note}
      />

      {/* 测绘引擎每日额度：设置页运行时页签撤下后，限额能力收进本页签 */}
      <Card
        title={
          <span className="flex items-center gap-2">
            <Gauge className="h-4 w-4" /> 测绘引擎每日额度
          </span>
        }
      >
        <div className="space-y-3">
          <p className="text-xs leading-relaxed text-muted-foreground">
            按天记账：任务创建时按余额收紧单任务上限，master 侧种子反查查询前查余额，worker 实际消耗随任务完成上报。
            worker 崩溃会少记——这是防超烧的保护性记账，不是审计。0 或负数表示不限。
          </p>
          <EngineLimitsCard />
        </div>
      </Card>

      <Modal
        title={`${historyTool} 更新历史`}
        open={historyOpen}
        onCancel={() => setHistoryOpen(false)}
        footer={null}
        width={680}
      >
        <Table
          rowKey={(_, i) => String(i)}
          size="small"
          loading={historyBusy}
          pagination={false}
          dataSource={history}
          columns={[
            { title: '时间', width: 160, render: (_: unknown, r: ToolUpdateRecord) => new Date(r.created_at).toLocaleString() },
            { title: '变更', width: 160, render: (_: unknown, r: ToolUpdateRecord) => (
              <span className="font-mono text-xs">{r.from_version || '—'} → {r.to_version}</span>
            ) },
            { title: '结果', width: 80, render: (_: unknown, r: ToolUpdateRecord) => (
              <Tag color={r.ok ? 'success' : 'error'}>{r.ok ? '成功' : '失败'}</Tag>
            ) },
            { title: '备注', render: (_: unknown, r: ToolUpdateRecord) => (
              <span className="text-xs text-muted-foreground break-all">{r.note}{r.sha256 ? ` · sha256:${r.sha256.slice(0, 12)}…` : ''}</span>
            ) },
          ] as never}
        />
      </Modal>
    </div>
  )
}

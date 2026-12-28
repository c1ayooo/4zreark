import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Button,
  Card,
  Checkbox,
  Input,
  InputNumber,
  Modal,
  Radio,
  Select,
  Switch,
  Table,
  Tag,
  Tooltip,
} from 'antd'
import type { TableProps } from 'antd'
import { Pencil, Plus, Radar, Save, Trash2 } from 'lucide-react'
import { getErrorMessage } from '@/lib/errors'
import { useToast } from '@/components/ui/use-toast'
import { useConfirm } from '@/components/common/confirm-provider'
import { formatDate } from '@/lib/utils'
import {
  proxyPoolApi,
  type ProxyDomain,
  type ProxyNode,
  type ProxyNodeCreateInput,
  type ProxyNodePolicy,
  type ProxyNodeType,
  type ProxyNodeUpdateInput,
  type ProxyPolicyConfig,
  type ProxyPolicyMode,
  type ProxyProbeResult,
} from '@/api/proxyPool'

// 卡片标题：主标题 + 说明小字，与设置页其他面板一致。
function cardTitle(title: string, desc: string) {
  return (
    <div className="flex flex-col gap-1">
      <span>{title}</span>
      <span className="text-xs font-normal leading-relaxed text-muted-foreground">{desc}</span>
    </div>
  )
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-1">
      <span className="text-xs text-muted-foreground">{label}</span>
      {children}
    </div>
  )
}

/** 三域与后端 outbound.Domains() 同序同义（internal/outbound/policy.go）。
 *  intel 域按后端实际覆盖面标注（policy.go domainOf：intel / tool_download /
 *  fingerprint_sync / nuclei；notify 不参与域策略）；osint 归组待 UI-DESIGN §6.20 定稿。 */
const DOMAINS: { key: ProxyDomain; label: string; desc: string; pending?: boolean }[] = [
  {
    key: 'scan',
    label: '扫描出网',
    desc: '侦察探测、漏洞验证、爬虫等面向扫描目标的出网；范围守卫与禁扫名单在代理之外照常生效。',
  },
  {
    key: 'osint',
    label: '开源情报出网',
    desc: '空间测绘、被动 DNS / 子域源、CT 日志等被动收集出网。',
    pending: true,
  },
  {
    key: 'intel',
    label: '情报与上游出网',
    desc: '漏洞情报同步、指纹 / 模板同步与上游工具下载；通知渠道暂不参与域策略，走存量模块配置。',
  },
]

const MODE_OPTIONS: { value: Exclude<ProxyPolicyMode, ''>; label: string }[] = [
  { value: 'direct', label: '直连' },
  { value: 'node', label: '指定节点' },
  { value: 'rotate', label: '轮转' },
]

const TYPE_OPTIONS: { value: ProxyNodeType; label: string }[] = [
  { value: 'http', label: 'HTTP' },
  { value: 'https', label: 'HTTPS' },
  { value: 'socks5', label: 'SOCKS5' },
]

const EMPTY_DRAFT: Record<ProxyDomain, ProxyNodePolicy> = {
  scan: { mode: '', node_ids: [] },
  osint: { mode: '', node_ids: [] },
  intel: { mode: '', node_ids: [] },
}

function splitBypassLines(text: string): string[] {
  return text
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l.length > 0)
}

// 旁路条目的前端校验（UX 层；权威校验在服务端 outbound.ValidatePolicies，
// 含 IPv6 CIDR 与归一化）。只拦一眼能看出的错，避免整次保存被服务端 400 打回。
function bypassLineError(raw: string): string | null {
  const e = raw.toLowerCase()
  if (/\s/.test(e) || e.includes('://')) return '不能包含空白或 scheme'
  if (e.includes('/')) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(e)
    if (!m) return '不是合法的 CIDR 段（形如 10.0.0.0/8）'
    const octetsOk = [1, 2, 3, 4].every((i) => Number(m[i]) <= 255)
    if (!octetsOk || Number(m[5]) > 32) return '不是合法的 CIDR 段'
    return null
  }
  if (!/^[a-z0-9.-]+$/.test(e) || !e.includes('.') || e.includes('..')) {
    return '不是合法的域名后缀或 IP'
  }
  return null
}

function policyEquals(a: ProxyNodePolicy, b: ProxyNodePolicy): boolean {
  // node_ids 后端保证是数组；这里仍兜一层，旧后端在未配置时给的是 null。
  return a.mode === b.mode && (a.node_ids ?? []).join(',') === (b.node_ids ?? []).join(',')
}

// 后端探活结论没有独立的 WAF 字段：回显服务返回非 200 时 error 文本为
// 「回显服务 … 返回 HTTP 4xx/5xx」（service/proxy_pool_service.go echoViaProxy）。
// 这里把 4xx 归类为「WAF 拦截」琥珀态呈现，其余失败一律「不可达」红态；原始
// 错误悬停可见，不冒充精确结论。
function probeState(res: ProxyProbeResult): 'ok' | 'waf' | 'fail' {
  if (res.ok) return 'ok'
  if (/返回 HTTP 4\d\d/.test(res.error ?? '')) return 'waf'
  return 'fail'
}

function ProbeCell({ node }: { node: ProxyNode }) {
  const res = node.last_probe_result
  if (!res) return <span className="text-xs text-muted-foreground">—</span>
  const tip = [res.error, res.exit_ip_note].filter(Boolean).join('\n')
  const state = probeState(res)
  const chip =
    state === 'ok' ? (
      <Tag className="border-transparent bg-emerald-600 text-white">
        可达 · {res.latency_ms}ms{res.exit_ip ? ` · 出口 ${res.exit_ip}` : ''}
      </Tag>
    ) : state === 'waf' ? (
      <Tag color="warning">WAF 拦截{res.tcp_ms > 0 ? ` · TCP ${res.tcp_ms}ms` : ''}</Tag>
    ) : (
      <Tag color="error">不可达</Tag>
    )
  return (
    <Tooltip title={tip || undefined}>
      <div className="flex flex-col items-start gap-0.5">
        {chip}
        {node.last_probe_at && (
          <span className="text-[11px] text-muted-foreground">{formatDate(node.last_probe_at)}</span>
        )}
      </div>
    </Tooltip>
  )
}

export interface ProxyPoolPanelProps {
  /** 面板内待保存改动条数上抛（0 = 无脏改动）；设置页据此渲染改动徽标并挂 beforeunload。 */
  onDirty?: (count: number) => void
}

export function ProxyPoolPanel({ onDirty }: ProxyPoolPanelProps) {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()

  // 节点池量级为几十个（service/proxy_pool_service.go 的量级注记），一页取全量
  // （page_size 上限 100），表格在前端翻页。行内启停要拿全行字段（服务端 Update
  // 是整行覆盖，缺 region/remark 会把它们清空），服务端翻页会丢掉不可见页的行。
  const nodesQuery = useQuery({
    queryKey: ['proxy-pool-nodes', 'all'],
    queryFn: () => proxyPoolApi.listNodes({ page: 1, page_size: 100 }),
    refetchOnWindowFocus: false,
  })
  const nodes: ProxyNode[] = nodesQuery.data?.data ?? []
  const nodesTruncated = (nodesQuery.data?.total ?? 0) > nodes.length

  const policiesQuery = useQuery({
    queryKey: ['proxy-pool-policies'],
    queryFn: () => proxyPoolApi.getPolicies(),
    // 面板持有未保存草稿：关掉窗口聚焦重取，防止后台刷新把草稿冲回已保存值。
    refetchOnWindowFocus: false,
  })
  const savedPolicies = policiesQuery.data?.data?.policies ?? null
  // useMemo 包一层：裸 `?? []` 每次渲染都产生新数组引用，会把 dirtyCount 的
  // useMemo 依赖打穿导致逐帧重算（react-hooks/exhaustive-deps）。
  const policyNodes = useMemo(
    () => policiesQuery.data?.data?.nodes ?? [],
    [policiesQuery.data],
  )

  // ---------------- 三域策略与旁路草稿（统一「保存」按钮，§6.19 脏状态口径） ----------------
  const [draft, setDraft] = useState<Record<ProxyDomain, ProxyNodePolicy>>(EMPTY_DRAFT)
  const [bypassText, setBypassText] = useState('')
  const [enabledOverrides, setEnabledOverrides] = useState<Record<number, boolean>>({})

  useEffect(() => {
    if (!savedPolicies) return
    // 草稿直接喂给节点多选的 value，进状态前把 node_ids 归一成数组。
    const load = (p: ProxyNodePolicy): ProxyNodePolicy => ({ ...p, node_ids: p.node_ids ?? [] })
    setDraft({ scan: load(savedPolicies.scan), osint: load(savedPolicies.osint), intel: load(savedPolicies.intel) })
    setBypassText((savedPolicies.bypass_no_proxy ?? []).join('\n'))
    setEnabledOverrides({})
  }, [savedPolicies])

  const bypassLines = useMemo(() => splitBypassLines(bypassText), [bypassText])
  const bypassInvalid = useMemo(
    () =>
      bypassLines
        .map((line, idx) => ({ line, no: idx + 1, error: bypassLineError(line) }))
        .filter((x): x is { line: string; no: number; error: string } => x.error !== null),
    [bypassLines],
  )

  const dirtyCount = useMemo(() => {
    if (!savedPolicies) return 0
    let n = 0
    for (const d of DOMAINS) {
      if (!policyEquals(draft[d.key], savedPolicies[d.key])) n++
    }
    if (bypassLines.join('\n') !== (savedPolicies.bypass_no_proxy ?? []).join('\n')) n++
    for (const b of policyNodes) {
      const v = enabledOverrides[b.id]
      if (v !== undefined && v !== b.enabled) n++
    }
    return n
  }, [savedPolicies, draft, bypassLines, enabledOverrides, policyNodes])

  // 脏计数只随 dirtyCount 变化上抛；回调放进 ref，避免父组件内联函数引发死循环。
  const dirtyCb = useRef(onDirty)
  dirtyCb.current = onDirty
  useEffect(() => {
    dirtyCb.current?.(dirtyCount)
  }, [dirtyCount])

  const setDomainMode = (d: ProxyDomain, mode: ProxyPolicyMode) =>
    setDraft((prev) => ({ ...prev, [d]: { ...prev[d], mode } }))
  const setDomainNodes = (d: ProxyDomain, ids: number[]) =>
    setDraft((prev) => ({ ...prev, [d]: { ...prev[d], node_ids: ids } }))

  // 策略页节点清单（含停用节点——禁用节点可被引用，出口解析时跳过，后端如实校验）。
  const nodeOptions = policyNodes.map((b) => ({
    value: b.id,
    label: `${b.name}（${b.host}:${b.port}${b.enabled ? '' : ' · 已停用'}）`,
  }))

  const save = useMutation({
    mutationFn: async () => {
      const cfg: ProxyPolicyConfig = {
        scan: draft.scan,
        osint: draft.osint,
        intel: draft.intel,
        bypass_no_proxy: bypassLines,
      }
      await proxyPoolApi.updatePolicies(cfg)
      // 行内启停：整行字段回写（凭据字段缺省 = 不变），随同一次保存生效。
      for (const b of policyNodes) {
        const enabled = enabledOverrides[b.id]
        if (enabled === undefined || enabled === b.enabled) continue
        const row = nodes.find((n) => n.id === b.id)
        await proxyPoolApi.updateNode(b.id, {
          name: row?.name ?? b.name,
          type: row?.type ?? b.type,
          host: row?.host ?? b.host,
          port: row?.port ?? b.port,
          region: row?.region ?? '',
          remark: row?.remark ?? '',
          enabled,
        })
      }
    },
    onSuccess: () => {
      toast({ title: '已保存', description: '出口策略立即生效，无需重启。' })
      setEnabledOverrides({})
      queryClient.invalidateQueries({ queryKey: ['proxy-pool-nodes'] })
      queryClient.invalidateQueries({ queryKey: ['proxy-pool-policies'] })
    },
    onError: (e: unknown) =>
      toast({ title: '保存失败', description: getErrorMessage(e), variant: 'destructive' }),
  })

  const doSave = () => {
    if (bypassInvalid.length > 0) {
      toast({
        title: '旁路列表有非法条目',
        description: `第 ${bypassInvalid.map((x) => x.no).join('、')} 行不是合法的域名后缀 / IP / CIDR，请修正后再保存。`,
        variant: 'destructive',
      })
      return
    }
    const missing = DOMAINS.filter(
      (d) =>
        (draft[d.key].mode === 'node' || draft[d.key].mode === 'rotate') &&
        draft[d.key].node_ids.length === 0,
    )
    if (missing.length > 0) {
      toast({
        title: '出口策略不完整',
        description: `${missing.map((m) => m.label).join('、')}需要至少选择一个节点。`,
        variant: 'destructive',
      })
      return
    }
    save.mutate()
  }

  const reset = async () => {
    if (dirtyCount === 0) return
    const ok = await confirm({
      title: `放弃 ${dirtyCount} 项改动？`,
      description: '未保存的修改将被丢弃，恢复为已保存值。',
    })
    if (!ok) return
    if (savedPolicies) {
      setDraft({ scan: savedPolicies.scan, osint: savedPolicies.osint, intel: savedPolicies.intel })
      setBypassText((savedPolicies.bypass_no_proxy ?? []).join('\n'))
    }
    setEnabledOverrides({})
  }

  // ---------------- 节点增删改与探活（即时生效，不进脏计数） ----------------
  const invalidatePool = () => {
    queryClient.invalidateQueries({ queryKey: ['proxy-pool-nodes'] })
    queryClient.invalidateQueries({ queryKey: ['proxy-pool-policies'] })
  }

  const createNode = useMutation({
    mutationFn: (body: ProxyNodeCreateInput) => proxyPoolApi.createNode(body),
    onSuccess: (res) => {
      toast({ title: res.message || '节点已创建' })
      closeNodeModal()
      invalidatePool()
    },
    onError: (e: unknown) =>
      toast({ title: '创建失败', description: getErrorMessage(e), variant: 'destructive' }),
  })

  const updateNode = useMutation({
    mutationFn: ({ id, body }: { id: number; body: ProxyNodeUpdateInput }) =>
      proxyPoolApi.updateNode(id, body),
    onSuccess: (res) => {
      toast({ title: res.message || '节点已更新' })
      closeNodeModal()
      invalidatePool()
    },
    onError: (e: unknown) =>
      toast({ title: '更新失败', description: getErrorMessage(e), variant: 'destructive' }),
  })

  const deleteNode = useMutation({
    mutationFn: (id: number) => proxyPoolApi.deleteNode(id),
    onSuccess: (_res, id) => {
      toast({ title: '节点已删除' })
      setEnabledOverrides((prev) => {
        const next = { ...prev }
        delete next[id]
        return next
      })
      invalidatePool()
    },
    onError: (e: unknown) =>
      toast({ title: '删除失败', description: getErrorMessage(e), variant: 'destructive' }),
  })

  const [probingIds, setProbingIds] = useState<Set<number>>(new Set())
  const probeOne = useMutation({
    mutationFn: (id: number) => proxyPoolApi.probeNode(id),
    onMutate: (id) => setProbingIds((prev) => new Set(prev).add(id)),
    onSettled: (_d, _e, id) =>
      setProbingIds((prev) => {
        const next = new Set(prev)
        next.delete(id)
        return next
      }),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['proxy-pool-nodes'] })
      const r = res.data
      if (r?.ok) {
        toast({
          title: `可达 · ${r.latency_ms}ms${r.exit_ip ? ` · 出口 ${r.exit_ip}` : ''}`,
        })
      } else {
        toast({ title: '不可达', description: r?.error || '探活失败', variant: 'destructive' })
      }
    },
    onError: (e: unknown) =>
      toast({ title: '探活失败', description: getErrorMessage(e), variant: 'destructive' }),
  })

  const probeMany = useMutation({
    mutationFn: () => proxyPoolApi.probeAll(),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['proxy-pool-nodes'] })
      const list = res.data ?? []
      const okCount = list.filter((x) => x.ok).length
      toast({
        title: `批量探活完成：${okCount}/${list.length} 可达`,
        description: list.length === 0 ? '没有启用中的节点。' : undefined,
      })
    },
    onError: (e: unknown) =>
      toast({ title: '批量探活失败', description: getErrorMessage(e), variant: 'destructive' }),
  })

  // ---------------- 新建 / 编辑弹窗（凭据只写不回显） ----------------
  const [nodeModalOpen, setNodeModalOpen] = useState(false)
  const [editingNode, setEditingNode] = useState<ProxyNode | null>(null)
  const [form, setForm] = useState({
    name: '',
    type: 'http' as ProxyNodeType,
    host: '',
    port: 8080,
    region: '',
    username: '',
    password: '',
    enabled: true,
    clearCreds: false,
  })
  const [formError, setFormError] = useState('')

  const closeNodeModal = () => setNodeModalOpen(false)

  const openCreate = () => {
    setEditingNode(null)
    setForm({
      name: '',
      type: 'http',
      host: '',
      port: 8080,
      region: '',
      username: '',
      password: '',
      enabled: true,
      clearCreds: false,
    })
    setFormError('')
    setNodeModalOpen(true)
  }

  const openEdit = (n: ProxyNode) => {
    setEditingNode(n)
    setForm({
      name: n.name,
      type: n.type,
      host: n.host,
      port: n.port,
      region: n.region,
      username: '',
      password: '',
      enabled: enabledOverrides[n.id] ?? n.enabled,
      clearCreds: false,
    })
    setFormError('')
    setNodeModalOpen(true)
  }

  const submitNodeModal = () => {
    const name = form.name.trim()
    const host = form.host.trim()
    if (!name) return setFormError('节点名称不能为空')
    if (!host) return setFormError('代理地址（host）不能为空')
    if (!Number.isInteger(form.port) || form.port < 1 || form.port > 65535) {
      return setFormError('端口须在 1–65535')
    }
    setFormError('')
    const base = {
      name,
      type: form.type,
      host,
      port: form.port,
      region: form.region.trim(),
      enabled: form.enabled,
    }
    if (editingNode) {
      const body: ProxyNodeUpdateInput = { ...base }
      // 隧道行的凭据不可改：表单已锁定，这里再拦一道，不带任何凭据字段
      if (isTunnelRow) {
        // 不带 username / password（缺省 = 不变）
      } else if (form.clearCreds) {
        // 空串 = 清除（服务端指针三态）。
        body.username = ''
        body.password = ''
      } else {
        // 凭据只写不回显：编辑框留空 = 字段缺省 = 不修改；填了才覆盖。
        if (form.username) body.username = form.username
        if (form.password) body.password = form.password
      }
      updateNode.mutate({ id: editingNode.id, body })
    } else {
      createNode.mutate({
        ...base,
        username: form.username || undefined,
        password: form.password || undefined,
      })
    }
  }

  // 隧道出口行（代理型节点，UI-DESIGN §6.24）：地址、类型与凭据由隧道维护，编辑弹窗里
  // 这几项只读，只能改名称 / 地区 / 备注与启用开关（服务端同样拒绝改动）
  const isTunnelRow = editingNode?.source === 'tunnel'

  // ---------------- 节点表 ----------------
  const columns: TableProps<ProxyNode>['columns'] = [
    {
      title: '名称',
      dataIndex: 'name',
      key: 'name',
      render: (v: string, n) => (
        <div className="flex flex-col">
          <span className="font-medium">{v}</span>
          {n.remark ? (
            <span className="text-xs text-muted-foreground">{n.remark}</span>
          ) : null}
        </div>
      ),
    },
    {
      title: '类型',
      dataIndex: 'type',
      key: 'type',
      width: 140,
      // 隧道出口行（代理型节点，UI-DESIGN §6.24）带「隧道」来源芯片：地址与凭据由隧道维护
      render: (v: ProxyNodeType, n) => (
        <div className="flex flex-wrap items-center gap-1">
          <Tag className="font-mono uppercase">{v}</Tag>
          {n.source === 'tunnel' && <Tag color="processing">隧道</Tag>}
        </div>
      ),
    },
    {
      title: '地址',
      key: 'addr',
      render: (_, n) => (
        <span className="font-mono text-xs">
          {n.host}:{n.port}
        </span>
      ),
    },
    {
      title: '区域',
      dataIndex: 'region',
      key: 'region',
      width: 120,
      ellipsis: true,
      render: (v: string) => (v ? <span className="text-xs">{v}</span> : <span className="text-xs text-muted-foreground">—</span>),
    },
    {
      title: '启用',
      key: 'enabled',
      width: 76,
      render: (_, n) => (
        <Switch
          size="small"
          checked={enabledOverrides[n.id] ?? n.enabled}
          onChange={(v) => setEnabledOverrides((prev) => ({ ...prev, [n.id]: v }))}
        />
      ),
    },
    {
      title: '探活',
      key: 'probe',
      render: (_, n) => <ProbeCell node={n} />,
    },
    {
      title: '操作',
      key: 'actions',
      width: 220,
      render: (_, n) => (
        <div className="flex flex-wrap gap-1">
          <Button
            size="small"
            icon={<Radar className="h-3.5 w-3.5" />}
            loading={probingIds.has(n.id)}
            onClick={() => probeOne.mutate(n.id)}
          >
            探活
          </Button>
          <Button size="small" icon={<Pencil className="h-3.5 w-3.5" />} onClick={() => openEdit(n)}>
            编辑
          </Button>
          {/* 隧道出口行随代理型节点走：到节点页删除对应节点，这里不提供删除 */}
          {n.source !== 'tunnel' && (
          <Button
            size="small"
            type="text"
            danger
            icon={<Trash2 className="h-3.5 w-3.5" />}
            onClick={async () => {
              const ok = await confirm({
                title: `删除节点「${n.name}」？`,
                description: '删除后出口策略中引用该节点的位置会被跳过（不连带改策略），操作不可恢复。',
                destructive: true,
                confirmText: '删除',
              })
              if (ok) deleteNode.mutate(n.id)
            }}
          />
          )}
        </div>
      ),
    },
  ]

  if (policiesQuery.isLoading || nodesQuery.isLoading) {
    return <Card loading />
  }
  if (policiesQuery.isError || nodesQuery.isError) {
    return (
      <Card>
        <div className="flex items-center gap-3">
          <span className="text-sm text-destructive">
            代理池读取失败：{getErrorMessage(policiesQuery.error ?? nodesQuery.error)}
          </span>
          <Button
            size="small"
            onClick={() => {
              policiesQuery.refetch()
              nodesQuery.refetch()
            }}
          >
            重试
          </Button>
        </div>
      </Card>
    )
  }

  return (
    <div className="space-y-4">
      <Card
        title={cardTitle(
          '代理节点',
          '出网代理节点池：可带凭据，凭据经信封加密落库，界面只显示掩码；保存时校验地址安全性（回环 / 云元数据等受限地址不可作为节点）。'
        )}
        extra={
          <div className="flex gap-2">
            <Button
              icon={<Radar className="h-4 w-4" />}
              loading={probeMany.isPending}
              onClick={() => probeMany.mutate()}
            >
              批量探活
            </Button>
            <Button type="primary" icon={<Plus className="h-4 w-4" />} onClick={openCreate}>
              新建节点
            </Button>
          </div>
        }
      >
        <div className="space-y-2">
          {nodesTruncated && (
            <p className="text-xs text-muted-foreground">节点数超过单页上限（100），仅显示前 100 个。</p>
          )}
          <Table
            columns={columns}
            dataSource={nodes}
            rowKey="id"
            size="small"
            pagination={{ hideOnSinglePage: true, pageSize: 10, showSizeChanger: true, showTotal: (t) => `共 ${t} 条记录` }}
            locale={{
              emptyText: (
                <div className="py-6 text-center text-sm text-muted-foreground">
                  还没有代理节点。新建节点，或对出网流量保持直连。
                </div>
              ),
            }}
          />
        </div>
      </Card>

      <Card
        title={cardTitle(
          '三域出口策略',
          '三个业务域各自指定出口：直连、固定走某个节点或按次轮转。未配置的域按存量模块级代理出网；保存后立即生效，无需重启。'
        )}
      >
        <div className="grid gap-3 xl:grid-cols-3">
          {DOMAINS.map((d) => {
            const pol = draft[d.key]
            return (
              <div key={d.key} className="rounded-md border p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{d.label}</span>
                  <span className="font-mono text-xs text-muted-foreground">{d.key}</span>
                  {d.pending && <Tag color="warning">归组待定</Tag>}
                </div>
                <p className="mt-0.5 text-xs leading-relaxed text-muted-foreground">{d.desc}</p>
                <Radio.Group
                  className="mt-2 flex flex-wrap gap-2"
                  value={pol.mode || undefined}
                  onChange={(e) => setDomainMode(d.key, e.target.value as ProxyPolicyMode)}
                >
                  {MODE_OPTIONS.map((m) => (
                    <Radio key={m.value} value={m.value}>
                      {m.label}
                    </Radio>
                  ))}
                </Radio.Group>
                {pol.mode === 'node' && (
                  <Select
                    className="mt-2 w-full"
                    placeholder="选择出口节点"
                    value={pol.node_ids[0] ?? undefined}
                    options={nodeOptions}
                    onChange={(v: number) => setDomainNodes(d.key, [v])}
                  />
                )}
                {pol.mode === 'rotate' && (
                  <Select
                    className="mt-2 w-full"
                    mode="multiple"
                    placeholder="选择参与轮转的节点（按次轮转）"
                    value={pol.node_ids}
                    options={nodeOptions}
                    onChange={(v: number[]) => setDomainNodes(d.key, v)}
                  />
                )}
                {pol.mode === '' && (
                  <p className="mt-1 text-xs text-muted-foreground">
                    未配置：按存量模块级代理出网（scan 域存量即直连）。
                  </p>
                )}
                {(pol.mode === 'node' || pol.mode === 'rotate') && pol.node_ids.length === 0 && (
                  <p className="mt-1 text-xs text-destructive">请至少选择一个节点。</p>
                )}
              </div>
            )
          })}
        </div>
      </Card>

      <Card
        title={cardTitle(
          '旁路直连（NO_PROXY）',
          '每行一条域名后缀 / IP / CIDR，命中的目标绕过代理直连。回环、链路本地、云元数据等安全硬拦截段不因代理或旁路配置放行。'
        )}
      >
        <Input.TextArea
          className="font-mono text-xs"
          rows={5}
          status={bypassInvalid.length > 0 ? 'error' : undefined}
          placeholder={'.example.com\n10.0.0.0/8\n203.0.113.7'}
          value={bypassText}
          onChange={(e) => setBypassText(e.target.value)}
        />
        {bypassInvalid.length > 0 && (
          <div className="mt-2 space-y-0.5 text-xs text-destructive">
            {bypassInvalid.map((x) => (
              <div key={x.no}>
                第 {x.no} 行「{x.line}」：{x.error}
              </div>
            ))}
          </div>
        )}
      </Card>

      <div className="flex flex-wrap items-center gap-3">
        <Button
          type="primary"
          icon={<Save className="h-4 w-4" />}
          disabled={dirtyCount === 0}
          loading={save.isPending}
          onClick={doSave}
        >
          保存{dirtyCount > 0 ? ` ${dirtyCount} 项改动` : ''}
        </Button>
        <Button disabled={dirtyCount === 0} onClick={reset}>
          重置
        </Button>
        <span className="text-xs text-muted-foreground">
          策略与节点启停随保存生效；新建 / 编辑 / 删除 / 探活即时生效。
        </span>
      </div>

      <Modal
        open={nodeModalOpen}
        onCancel={closeNodeModal}
        width={560}
        title={editingNode ? `编辑节点 · ${editingNode.name}` : '新建节点'}
        footer={
          <div className="flex justify-end gap-2">
            <Button onClick={closeNodeModal}>取消</Button>
            <Button
              type="primary"
              loading={createNode.isPending || updateNode.isPending}
              onClick={submitNodeModal}
            >
              {editingNode ? '保存' : '创建'}
            </Button>
          </div>
        }
      >
        <div className="space-y-3">
          {formError && <p className="text-sm text-destructive">{formError}</p>}
          {isTunnelRow && (
            <p className="rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-xs text-muted-foreground">
              这是代理型节点的隧道出口：地址、类型与凭据由隧道自动维护（只绑 127.0.0.1），这里只能改名称、区域与启用开关；
              要换目标机或删除它，请到节点页处理对应的代理型节点。
            </p>
          )}
          <div className="grid grid-cols-2 gap-3">
            <Field label="名称">
              <Input
                value={form.name}
                onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))}
                placeholder="节点名称"
              />
            </Field>
            <Field label="类型">
              <Select
                disabled={isTunnelRow}
                value={form.type}
                options={TYPE_OPTIONS}
                onChange={(v: ProxyNodeType) => setForm((f) => ({ ...f, type: v }))}
              />
            </Field>
            <Field label="地址（host）">
              <Input
                className="font-mono"
                disabled={isTunnelRow}
                value={form.host}
                onChange={(e) => setForm((f) => ({ ...f, host: e.target.value }))}
                placeholder="proxy.example.com 或 1.2.3.4"
              />
            </Field>
            <Field label="端口">
              <InputNumber
                className="w-full"
                disabled={isTunnelRow}
                min={1}
                max={65535}
                value={form.port}
                onChange={(v) => setForm((f) => ({ ...f, port: typeof v === 'number' ? v : 0 }))}
              />
            </Field>
            <Field label="区域（可选）">
              <Input
                value={form.region}
                onChange={(e) => setForm((f) => ({ ...f, region: e.target.value }))}
                placeholder="如 香港 / AWS us-east-1"
              />
            </Field>
            <Field label="启用">
              <div className="flex h-8 items-center">
                <Switch
                  checked={form.enabled}
                  onChange={(v) => setForm((f) => ({ ...f, enabled: v }))}
                />
              </div>
            </Field>
          </div>

          <div className="rounded-md border p-3">
            <p className="text-xs text-muted-foreground">凭据（可选，只写不回显）</p>
            <div className="mt-2 grid grid-cols-2 gap-3">
              <Field label="用户名">
                <Input
                  autoComplete="off"
                  disabled={form.clearCreds || isTunnelRow}
                  value={form.username}
                  onChange={(e) => setForm((f) => ({ ...f, username: e.target.value }))}
                  placeholder={
                    editingNode
                      ? editingNode.username || '留空表示不修改'
                      : '可选'
                  }
                />
              </Field>
              <Field label="密码">
                <Input.Password
                  autoComplete="new-password"
                  disabled={form.clearCreds || isTunnelRow}
                  value={form.password}
                  onChange={(e) => setForm((f) => ({ ...f, password: e.target.value }))}
                  placeholder={
                    editingNode
                      ? editingNode.has_password
                        ? '已设置（留空表示不修改）'
                        : '留空表示不修改'
                      : '可选'
                  }
                />
              </Field>
            </div>
            {editingNode && !isTunnelRow && (editingNode.username || editingNode.has_password) && (
              <Checkbox
                className="mt-2"
                checked={form.clearCreds}
                onChange={(e) => setForm((f) => ({ ...f, clearCreds: e.target.checked }))}
              >
                清除已保存的凭据
              </Checkbox>
            )}
            <p className="mt-2 text-xs leading-relaxed text-muted-foreground">
              凭据经信封加密落库，任何界面只显示掩码（用户名 {editingNode?.username || 'u***'} 形式、
              密码只有有无标记）；服务端未配置主密钥（ZRE_SECRET_KEY）时带凭据保存会被拒绝。
            </p>
          </div>
        </div>
      </Modal>
    </div>
  )
}

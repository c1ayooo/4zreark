/**
 * 哨兵 · 发现（合并原「分析产物」页，2026-12-25）
 *
 * 只收 severity ∈ {high, critical} 的发现，页内两页签（?tab=，默认列表）：
 *   - 发现列表：验证视角——列表直接展示验证产物状态（python-poc / nuclei / poc-verify），
 *     行展开即方案 B 验证卡（环境事实 + 时间线 + verdict 横幅），不跳页；
 *   - 产物与发布：原「分析产物」页的产物治理（状态流转 / 下载 / 发布 PoC 库）。
 *   判定依据（reasoning + hunk 证据）在「提交」页。
 *
 * 真实接口：
 *   GET /api/sentinel/findings/summary              → 统计卡
 *   GET /api/sentinel/findings?min_severity=high&…  → 列表（含产物摘要）
 */
import { useEffect, useMemo, useState } from 'react'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import { Button, Table, Tooltip } from 'antd'
import type { TableProps } from 'antd'
import { CheckCircle2, Flame, ListChecks, ShieldCheck } from 'lucide-react'
import { sentinelApi, type SentinelArtifactStatus, type SentinelFinding } from '@/api/sentinel'
import SegmentedControl from '@/components/intel/SegmentedControl'
import { useToast } from '@/components/ui/use-toast'
import { useConfirm } from '@/components/common/confirm-provider'
import PocVerifyCard from './audit/PocVerifyCard'
import JudgmentBasisCard from './audit/JudgmentBasisCard'
import FindingArtifactsCard from './audit/FindingArtifactsCard'
import { FindingChainCard } from './audit/FindingChainCard'
import ArtifactsPanel from './ArtifactsPanel'
import { PageHeader, SeverityTag, VulnClassTag, FindingGradeTag, FindingStatusTag, extractCves, IntelSearchChip, fmtNumber, fmtTime } from './audit/shared'

type FindingsTab = 'list' | 'artifacts'

const TAB_DEFAULT: FindingsTab = 'list'

function parseTab(raw: string | null): FindingsTab {
  return raw === 'artifacts' ? 'artifacts' : TAB_DEFAULT
}

type ArtifactSummary = NonNullable<SentinelFinding['artifacts']>[number]

/** 产物状态 → 徽标样式（verified 绿 / draft 橙 / 其他灰；只用 §2.2 语义令牌） */
function artifactBadge(a: ArtifactSummary) {
  const style: Record<SentinelArtifactStatus | string, string> = {
    verified: 'border-ok-tag-border bg-ok-tag-bg text-ok-tag',
    draft: 'border-sev-medium-soft-border bg-sev-medium-soft-bg text-sev-medium-soft-text',
    pending_review: 'border-sev-medium-soft-border bg-sev-medium-soft-bg text-sev-medium-soft-text',
    rejected: 'border-border bg-muted text-muted-foreground',
    deprecated: 'border-border bg-muted text-muted-foreground line-through',
  }
  return style[a.status] ?? 'border-border bg-muted text-muted-foreground'
}

/** 三类验证产物的展示定义：label + 匹配规则（与后端生成端约定一致） */
const TRACKED_ARTIFACTS: { key: string; label: string; match: (a: ArtifactSummary) => boolean; hint: string }[] = [
  {
    key: 'python-poc',
    label: 'python-poc',
    match: (a) => a.kind === 'poc' && a.title === 'python-poc',
    hint: 'Python 验证脚本：verified 后自动入队靶场验证',
  },
  {
    key: 'nuclei',
    label: 'Neutron',
    match: (a) => a.kind === 'nuclei',
    hint: 'Neutron 模板草稿：verified 后可发布 PoC 库',
  },
  {
    key: 'poc-verify',
    label: 'poc-verify',
    match: (a) => a.kind === 'repro_log' && a.title === 'poc-verify',
    hint: '靶场验证结论产物（机器生成，verified）',
  },
]

function ArtifactCell({ finding }: { finding: SentinelFinding }) {
  const arts = finding.artifacts ?? []
  if (!arts.length) {
    return (
      <Tooltip title="该发现还没有验证产物。高危命中后会自动草拟 python-poc / Neutron 模板（旧数据早于产物流水线，可到发现详情手动触发）。">
        <span className="text-[11px] text-muted-foreground">未生成</span>
      </Tooltip>
    )
  }
  return (
    <div className="flex flex-wrap gap-1">
      {TRACKED_ARTIFACTS.map((t) => {
        const a = arts.find(t.match)
        if (!a) return <span key={t.key} className="rounded border border-border px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground/60">{t.label} 无</span>
        return (
          <Tooltip key={t.key} title={`${t.hint} · 状态 ${a.status}`}>
            <span className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${artifactBadge(a)}`}>
              {t.label} {a.status}
            </span>
          </Tooltip>
        )
      })}
    </div>
  )
}

export default function HighRiskFindingsPage() {
  const [searchParams, setSearchParams] = useSearchParams()
  const tab = parseTab(searchParams.get('tab'))

  const setTab = (next: FindingsTab) => {
    setSearchParams(next === TAB_DEFAULT ? {} : { tab: next }, { replace: true })
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="发现"
        desc="只收 severity ∈ {high, critical} 的发现：列表页签看验证产物与靶场验证卡，产物与发布页签做产物治理（verified 前不可下载、不可发布）。判定依据（reasoning / hunk 证据）在「提交」页。"
        actions={
          <SegmentedControl<FindingsTab>
            ariaLabel="发现视角"
            value={tab}
            onChange={setTab}
            options={[
              { value: 'list', label: '发现列表' },
              { value: 'artifacts', label: '产物与发布' },
            ]}
          />
        }
      />
      {tab === 'list' ? <FindingsListTab /> : <ArtifactsPanel />}
    </div>
  )
}

/** 发现列表页签：统计卡即筛选 + 行展开验证卡（原高危漏洞工作台主体）。 */
function FindingsListTab() {
  const [page, setPage] = useState(1)
  const [size, setSize] = useState(20)
  const [expandedKeys, setExpandedKeys] = useState<readonly React.Key[]>([])

  const summaryQuery = useQuery({
    queryKey: ['sentinel', 'findings-summary'],
    queryFn: () => sentinelApi.findingsSummary(),
    refetchInterval: 30_000,
  })
  const sum = summaryQuery.data

  /** 统计卡即筛选：all=全部，verified=已机器验证，pending=未验证，confirmed=人工确认 */
  const [filter, setFilter] = useState<'all' | 'verified' | 'pending' | 'confirmed'>('all')
  const filterParams = {
    min_severity: 'high',
    verified: filter === 'verified' ? 'true' : filter === 'pending' ? 'false' : undefined,
    status: filter === 'confirmed' ? 'confirmed' : undefined,
  }

  useEffect(() => setPage(1), [filter])

  const findingsQuery = useQuery({
    queryKey: ['sentinel', 'findings', { ...filterParams, page, size }],
    // 切筛选/翻页时保留上一份数据渲染，列表不塌陷（消除点击闪烁）
    placeholderData: keepPreviousData,
    queryFn: () => sentinelApi.findings({ ...filterParams, page, size }),
    refetchInterval: 30_000,
  })
  const items = findingsQuery.data?.list ?? []
  const total = findingsQuery.data?.total ?? 0

  // 差分复现（Tier 3a，pocsmith 沙箱）：此前仅 MCP 可触发，这里补 UI 通道。
  // 需要 verified kind=poc + repro-plan 产物；前置不满足时后端 400，toast 展示原因。
  const { toast } = useToast()
  const confirm = useConfirm()
  const qc = useQueryClient()
  const repro = useMutation({
    mutationFn: (findingId: number) => sentinelApi.reproFinding(findingId),
    onSuccess: () => {
      toast({ title: '差分复现已入队（pocsmith 串行执行）' })
      qc.invalidateQueries({ queryKey: ['sentinel', 'findings'] })
      qc.invalidateQueries({ queryKey: ['sentinel', 'poc-verify'] })
    },
    onError: (e: Error) => toast({ title: '差分复现入队失败', description: e.message, variant: 'destructive' }),
  })

  const triggerRepro = async (row: SentinelFinding) => {
    const ok = await confirm({
      title: `对发现 #${row.id} 发起差分复现？`,
      description: '需要 verified 的 python-poc 与 repro-plan 产物；在 pocsmith 沙箱做 vuln/fix 差分验证。',
    })
    if (ok) repro.mutate(row.id)
  }

  const cards = useMemo(
    () => [
      { key: 'all', title: '高危发现', value: sum?.high_risk, icon: Flame, hint: 'severity ∈ {high, critical}，点击查看全部', tone: 'text-destructive' },
      { key: 'verified', title: '已机器验证', value: sum?.verified, icon: ShieldCheck, hint: '靶场验证 / 差分复现通过，点击筛选', tone: 'text-primary' },
      { key: 'pending', title: '待验证', value: sum?.pending_poc, icon: ListChecks, hint: '尚未机器确认，点击筛选', tone: 'text-orange-500' },
      { key: 'confirmed', title: '人工确认', value: sum?.confirmed, icon: CheckCircle2, hint: 'status = confirmed，点击筛选', tone: 'text-blue-500' },
    ],
    [sum],
  )

  const columns: TableProps<SentinelFinding>['columns'] = [
    {
      title: '发现',
      dataIndex: 'title',
      ellipsis: true,
      render: (_, row) => {
        // 发现接口没有结构化 cve 字段；title/detail 文本里真出现 CVE 编号才给「查情报」芯片
        const cves = extractCves(row.title, row.detail)
        return (
          <div className="space-y-0.5">
            <div className="text-[13px] font-medium">{row.title}</div>
            <div className="font-mono text-[10.5px] text-muted-foreground">
              {row.repo_full_name} · {row.sha.slice(0, 8)} · {fmtTime(row.created_at)}
            </div>
            {cves.length > 0 && (
              <div className="flex flex-wrap gap-1 pt-0.5">
                {cves.map((c) => (
                  <IntelSearchChip key={c} cve={c} />
                ))}
              </div>
            )}
          </div>
        )
      },
    },
    {
      title: '类别',
      dataIndex: 'vuln_class',
      width: 110,
      render: (v: string) => <VulnClassTag vulnClass={v} />,
    },
    {
      title: '严重度',
      dataIndex: 'severity',
      width: 95,
      render: (v: string) => <SeverityTag severity={v} />,
    },
    {
      title: '评级',
      dataIndex: 'grade',
      width: 65,
      render: (v: string) => <FindingGradeTag grade={v ?? ''} />,
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 95,
      render: (v: string) => <FindingStatusTag status={v} />,
    },
    {
      title: '验证产物',
      dataIndex: 'artifacts',
      width: 280,
      render: (_, row) => <ArtifactCell finding={row} />,
    },
    {
      title: '机器验证',
      dataIndex: 'verified_at',
      width: 110,
      render: (v: string | null) =>
        v ? (
          <span
            className="inline-flex items-center gap-1 rounded border border-ok-tag-border bg-ok-tag-bg px-1.5 py-0.5 text-[11px] text-ok-tag"
            title={`verified_by 靶场验证/差分复现 · ${fmtTime(v)}`}
          >
            <ShieldCheck size={11} />
            通过
          </span>
        ) : (
          <span className="text-[11px] text-muted-foreground" title="尚未通过靶场验证 / 差分复现确认">未验证</span>
        ),
    },
    {
      title: '',
      key: 'op',
      width: 96,
      render: (_, row) => (
        <span
          className="cursor-pointer text-[12px] text-primary hover:underline"
          title="展开查看判定依据与靶场验证卡"
          onClick={(e) => {
            e.stopPropagation()
            const key = expandedKeys.includes(row.id) ? expandedKeys.filter((k) => k !== row.id) : [...expandedKeys, row.id]
            setExpandedKeys(key)
          }}
        >
          查看依据
        </span>
      ),
    },
  ]

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {cards.map((c) => {
          const active = filter === c.key
          return (
            <button
              key={c.key}
              type="button"
              onClick={() => setFilter(c.key as typeof filter)}
              className={`rounded-2xl border bg-card px-5 py-4 text-left transition-colors ${
                active ? 'border-primary ring-1 ring-primary' : 'border-border hover:border-primary/40'
              }`}
            >
              <div className="mb-1 flex items-center gap-2 text-[12px] text-muted-foreground">
                <c.icon size={14} className={c.tone} />
                {c.title}
                {active && <span className="ml-auto text-[10px] text-primary">筛选中</span>}
              </div>
              <div className="text-2xl font-bold tracking-tight">{fmtNumber(c.value)}</div>
              <div className="mt-0.5 text-[10.5px] text-muted-foreground/80">{c.hint}</div>
            </button>
          )
        })}
      </div>

      <Table<SentinelFinding>
        rowKey="id"
        size="small"
        loading={findingsQuery.isLoading}
        columns={columns}
        dataSource={items}
        expandable={{
          /** 行展开 = 判定依据卡 + LLM 产物内容卡（poc/nuclei 本体）+ 方案 B 靶场验证卡：
           *  不跳页，原地看「凭什么判 → LLM 生成了什么 → 验证结论」并触发验证 */
          expandedRowRender: (r) => (
            <div className="space-y-3 py-1">
              <JudgmentBasisCard commitId={r.commit_id} finding={r} />
              <FindingChainCard findingId={r.id} />
              <FindingArtifactsCard findingId={r.id} />
              <div className="flex items-center justify-end gap-2">
                <Button size="small" onClick={() => void triggerRepro(r)} loading={repro.isPending && repro.variables === r.id}>
                  差分复现
                </Button>
              </div>
              <PocVerifyCard findingId={r.id} />
            </div>
          ),
          rowExpandable: () => true,
          expandedRowKeys: expandedKeys,
          onExpandedRowsChange: (keys) => setExpandedKeys(keys),
        }}
        pagination={{
          current: page,
          pageSize: size,
          total,
          showSizeChanger: true,
          showTotal: (t) => `共 ${fmtNumber(t)} 条高危发现`,
          onChange: (p, s) => {
            setPage(p)
            setSize(s)
          },
        }}
      />
    </div>
  )
}

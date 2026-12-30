import { useState } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Link, useNavigate } from 'react-router-dom'
import type { TableProps } from 'antd'
import { Globe } from 'lucide-react'
import { assetApi, type Site } from '@/api/assets'
import { SegmentedControl } from '@/components/intel'
import { StatusTag } from '@/components/ui/StatusTag'
import { useDebouncedValue } from '@/hooks/useDebouncedValue'
import { siteHostLabel } from '@/lib/utils'
import { stateLabel } from '@/pages/assets/components/AssetDetailDrawer'
import {
  CertDimension,
  CipDimension,
  FileLeakDimension,
  ServiceDimension,
  StatfingerDimension,
  WihDimension,
} from '@/components/assets/dimensions'
import {
  ASSETS_SUBS,
  ListStates,
  TabTable,
  TabToolbar,
  type AssetsSub,
} from './shared'

// 「资产」页签（UI-DESIGN §6.12）：子分段 站点｜服务｜证书｜文件泄露｜C段｜指纹统计｜WIH（写 ?sub=）。
// 站点＝本页紧凑表（资产 / 风险 / 标题 / 连通 / 记录 / 操作「详情」），范围锁定本资产组；
// 其余六项＝§6.10 六维组件原样复用（非受控、自持筛选），不复制一份。
// 站点级操作（探测 / 星标 / 保护 / 删除）在资产搜索页，工具行右端「在资产搜索中打开」过去。

const PAGE_SIZE = 20

const priorityVariant = (p: string) => {
  if (p === 'p0' || p === 'p1') return 'destructive' as const
  if (p === 'p2') return 'default' as const
  if (p === 'p3') return 'secondary' as const
  return 'outline' as const
}

const riskTitle = (s: Site) =>
  [`风险评分 ${s.risk_score}`, ...(s.risk_factors ?? []).map((f) => `${f.points > 0 ? '+' : ''}${f.points} ${f.detail}`)].join('\n')

function SiteTable({ projectId, polling }: { projectId: number; polling?: boolean }) {
  const navigate = useNavigate()
  const [rawQ, setRawQ] = useState('')
  const [page, setPage] = useState(1)
  const q = useDebouncedValue(rawQ, 300)

  const query = useQuery({
    queryKey: ['project-detail', 'sites', projectId, q, page],
    queryFn: () =>
      assetApi.list({ project_id: projectId, kind: 'site', q: q || undefined, page, page_size: PAGE_SIZE }),
    placeholderData: keepPreviousData,
    // 任务运行中每 5 秒跟随刷新（后端 10 秒定时落库），终态即停
    refetchInterval: polling ? 5000 : false,
  })
  const rows = (query.data?.data.items ?? []) as Site[]
  const total = query.data?.data.total ?? 0

  const columns: TableProps<Site>['columns'] = [
    {
      title: '资产',
      key: 'asset',
      render: (_, s) => (
        <div className="flex min-w-0 items-center gap-2">
          {s.icon_sha256 ? (
            <img
              src={assetApi.iconURL(s.icon_sha256)}
              alt=""
              loading="lazy"
              className="size-3.5 shrink-0 rounded-sm object-contain"
            />
          ) : (
            <Globe className="size-3.5 shrink-0 text-ink-5" aria-hidden />
          )}
          <div className="min-w-0">
            <div className="truncate text-[13px] font-medium text-ink-1" title={s.host || s.value}>
              {siteHostLabel(s.host, s.value)}
            </div>
            <div className="mt-0.5 flex items-center gap-1.5 overflow-hidden whitespace-nowrap text-xs text-ink-5">
              <span className="tabular-nums">{s.http_status || '—'}</span>
              <span>{s.ip || '—'}</span>
              {s.technology_stack?.length > 0 && (
                <span className="truncate">
                  · {s.technology_stack.slice(0, 2).join(', ')}
                  {s.technology_stack.length > 2 ? ` +${s.technology_stack.length - 2}` : ''}
                </span>
              )}
            </div>
          </div>
        </div>
      ),
    },
    {
      title: '风险',
      key: 'risk',
      width: 96,
      align: 'right',
      render: (_, s) =>
        s.risk_score ? (
          <StatusTag variant={priorityVariant(s.priority)} className="tabular-nums">
            <span title={riskTitle(s)}>{(s.priority || 'P?').toUpperCase()} · {s.risk_score}</span>
          </StatusTag>
        ) : (
          <span className="text-ink-6">—</span>
        ),
    },
    {
      title: '标题',
      dataIndex: 'title',
      key: 'title',
      ellipsis: true,
      render: (v: string) => <span className="text-ink-2">{v || '—'}</span>,
    },
    {
      title: '连通',
      key: 'state',
      width: 110,
      render: (_, s) => (
        <>
          <StatusTag
            variant={s.state === 'lost' ? 'destructive' : s.state === 'reachable' ? 'default' : 'secondary'}
          >
            {stateLabel[s.state] ?? s.state}
          </StatusTag>
          {s.consecutive_failures > 0 && (
            <span className="ml-1 text-xs text-poison-text">×{s.consecutive_failures}</span>
          )}
        </>
      ),
    },
    {
      title: '记录',
      dataIndex: 'record_count',
      key: 'records',
      width: 82,
      align: 'right',
      onCell: (s) => ({ title: `入口 ${s.endpoint_count} · 指纹 ${s.fingerprint_count}` }),
      render: (v: number) => <span className="text-xs tabular-nums text-ink-4">{v}</span>,
    },
    {
      title: '操作',
      key: 'actions',
      width: 72,
      align: 'right',
      render: (_, s) => (
        <Link to={`/assets/${s.id}`} className="text-xs text-info hover:underline">
          详情
        </Link>
      ),
    },
  ]

  return (
    <div className="space-y-3">
      <TabToolbar
        search={rawQ}
        onSearch={(v) => {
          setRawQ(v)
          setPage(1)
        }}
        placeholder="搜索站点 / IP / 标题"
        links={[{ to: `/assets?project_id=${projectId}`, label: '在资产搜索中打开' }]}
      />
      <ListStates
        query={query}
        isEmpty={rows.length === 0}
        errorTitle="站点加载失败"
        empty={{
          icon: Globe,
          title: q ? '没有匹配的站点' : '还没有站点',
          description: q ? undefined : '种子收集或信息收集任务完成后，发现的站点会落在这里。',
          actions: q ? undefined : (
            <Link to={`/projects/${projectId}?tab=targets`} className="text-info text-xs hover:underline">
              去采集目标
            </Link>
          ),
        }}
      >
        <TabTable<Site>
          columns={columns}
          rows={rows}
          rowKey="id"
          loading={query.isFetching}
          page={page}
          pageSize={PAGE_SIZE}
          total={total}
          onPageChange={setPage}
          onRow={(s) => ({
            className: 'cursor-pointer',
            onClick: (e) => {
              if ((e.target as HTMLElement).closest('a')) return
              navigate(`/assets/${s.id}`)
            },
          })}
        />
      </ListStates>
    </div>
  )
}

export default function AssetsTab({
  projectId,
  sub,
  onSubChange,
  polling,
}: {
  projectId: number
  sub: AssetsSub
  onSubChange: (sub: AssetsSub) => void
  polling?: boolean
}) {
  const isSites = sub === 'sites'
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <SegmentedControl<AssetsSub>
          ariaLabel="资产维度"
          value={sub}
          onChange={onSubChange}
          options={ASSETS_SUBS}
        />
        {!isSites && (
          <TabToolbar links={[{ to: `/assets?project_id=${projectId}&dim=${sub}`, label: '在资产搜索中打开' }]} />
        )}
      </div>
      {sub === 'sites' ? (
        <SiteTable projectId={projectId} polling={polling} />
      ) : sub === 'service' ? (
        <ServiceDimension projectId={projectId} />
      ) : sub === 'cert' ? (
        <CertDimension projectId={projectId} />
      ) : sub === 'fileleak' ? (
        <FileLeakDimension projectId={projectId} />
      ) : sub === 'cip' ? (
        <CipDimension projectId={projectId} />
      ) : sub === 'statfinger' ? (
        <StatfingerDimension projectId={projectId} />
      ) : (
        <WihDimension projectId={projectId} />
      )}
    </div>
  )
}

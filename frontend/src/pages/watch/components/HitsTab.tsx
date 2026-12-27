import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, RefreshCw, Tag as TagIcon } from 'lucide-react'
import { Button, Table, Tooltip } from 'antd'
import type { TableProps } from 'antd'
import { watchApi, type WatchHit } from '@/api/watch'
import EmptyState from '@/components/common/EmptyState'
import { MaturityPill, Tag, SEVERITY_LABELS, toSeverity } from '@/components/intel'
import type { TagTone } from '@/components/intel/Tag'
import SegmentedControl from '@/components/intel/SegmentedControl'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'
import { formatDate } from '@/lib/utils'

// 命中记录 Tab（/watch?tab=hits）：关注清单词库命中（word）与真实资产命中（asset）
// 统一列表，数据源 GET /watch/hits（api/watch.ts 的 watchApi.listHits，按当前账号隔离）。
// 行内带情报实体反查字段（vp_id/title/cve/severity/maturity）与资产反查字段（host/project_name）：
// vp_id 非空才给 /intel/:vpId 详情链接，为空（旧行未归并）只显示「情报 #id」占位，不编造跳转。
// 「重算命中」走 POST /watch/match/run：立即排队、异步重算（60s 节流），排队后在 6s / 20s
// 各失效一次命中列表与匹配现状缓存（定时器随组件卸载清理）。

type HitFilter = '' | 'word' | 'asset'

/** 匹配类型 → 中文标签（match_type 枚举：word / asset） */
const MATCH_TYPE_LABELS: Record<string, string> = {
  word: '词库命中',
  asset: '资产命中',
}

/** 匹配类型 → 令牌色 Tag（asset＝AI 紫 / word＝信息蓝，对应 UI-DESIGN §5.4 语义档） */
function MatchTypeTag({ type }: { type: string }) {
  const isAsset = type === 'asset'
  return (
    <Tag tone={isAsset ? 'ai' : 'blue'}>
      <TagIcon size={10} />
      {MATCH_TYPE_LABELS[type] ?? type}
    </Tag>
  )
}

/** 严重度 → Tag 令牌色档（critical/high 红、medium 琥珀、low 蓝、unknown/'' 中性） */
const SEVERITY_TAG_TONE: Record<string, TagTone> = {
  critical: 'red',
  high: 'red',
  medium: 'core',
  low: 'blue',
  unknown: 'neutral',
}

export default function HitsTab() {
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const [matchType, setMatchType] = useState<HitFilter>('')
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)

  const hitsQuery = useQuery({
    queryKey: ['watch', 'hits', { matchType, page, pageSize }],
    queryFn: () =>
      watchApi.listHits({
        match_type: (matchType || undefined) as 'word' | 'asset' | undefined,
        page,
        page_size: pageSize,
      }),
    placeholderData: keepPreviousData,
  })
  const hits: WatchHit[] = hitsQuery.data?.data ?? []
  const total = hitsQuery.data?.total ?? 0

  // 排队后的延迟刷新定时器：组件卸载时统一清理
  const timersRef = useRef<ReturnType<typeof setTimeout>[]>([])
  useEffect(
    () => () => {
      timersRef.current.forEach((t) => clearTimeout(t))
      timersRef.current = []
    },
    []
  )

  const scheduleRefresh = () => {
    const fire = () => {
      queryClient.invalidateQueries({ queryKey: ['watch', 'hits'] })
      queryClient.invalidateQueries({ queryKey: ['watch', 'match-status'] })
    }
    timersRef.current.push(setTimeout(fire, 6_000))
    timersRef.current.push(setTimeout(fire, 20_000))
  }

  // 手动重算命中：服务端 60s 节流；queued＝已排队（异步重算，稍后自动失效缓存刷新），
  // throttled＝节流窗口内重复点击（不是错误）
  const runMatch = useMutation({
    mutationFn: watchApi.runMatch,
    onSuccess: (res) => {
      const d = res.data
      if (d.queued) {
        toast({ title: '已排队重算，通常十几秒内生效' })
        scheduleRefresh()
      } else if (d.throttled) {
        toast({ title: `刚重算过，${d.retry_after} 秒后可再试` })
      } else {
        toast({ title: '已提交重算请求' })
        scheduleRefresh()
      }
    },
    onError: (e) => toast({ title: '命中重算失败', description: getErrorMessage(e), variant: 'destructive' }),
  })

  const columns: TableProps<WatchHit>['columns'] = [
    {
      title: '时间',
      dataIndex: 'matched_at',
      width: 150,
      render: (v: string) => <span className="text-xs text-muted-foreground">{formatDate(v)}</span>,
    },
    {
      title: '命中词 / 分组',
      dataIndex: 'word',
      render: (_, h) => (
        <div className="min-w-0">
          <div className="text-sm font-medium">{h.word}</div>
          <div className="mt-0.5 flex flex-wrap items-center gap-1 text-[11px] text-muted-foreground">
            <span className="font-mono">{h.slug}</span>
            {h.evidence && (
              <span className="truncate" title={h.evidence}>
                · {h.evidence}
              </span>
            )}
          </div>
        </div>
      ),
    },
    {
      title: '匹配类型',
      dataIndex: 'match_type',
      width: 104,
      render: (_, h) => (
        <Tooltip
          title={
            h.match_type === 'asset'
              ? '情报受影响组件 × 资产组内站点的指纹命中'
              : '情报标题/描述/受影响组件与关注产品词库的词条命中'
          }
        >
          {/* Tag 不转发 ref，包一层 DOM 节点让 Tooltip 定位 */}
          <span className="inline-flex">
            <MatchTypeTag type={h.match_type} />
          </span>
        </Tooltip>
      ),
    },
    {
      title: '命中站点',
      dataIndex: 'host',
      width: 200,
      render: (_, h) =>
        h.match_type === 'asset' && h.host ? (
          <div className="min-w-0">
            <div className="truncate font-mono text-sm" title={h.host}>
              {h.host}
            </div>
            {h.project_name && (
              <div className="mt-0.5 truncate text-[11px] text-muted-foreground" title={h.project_name}>
                {h.project_name}
              </div>
            )}
          </div>
        ) : (
          <span className="text-xs text-muted-foreground">—</span>
        ),
    },
    {
      title: '关联漏洞',
      dataIndex: 'vp_id',
      width: 280,
      render: (_, h) => {
        // vp_id 非空＝已归并到统一实体，可跳详情；空串（旧行未归并）只显示情报 ID 占位
        if (h.vp_id) {
          const sev = toSeverity(h.severity)
          return (
            <div className="min-w-0">
              <Link
                to={`/intel/${encodeURIComponent(h.vp_id)}`}
                className="line-clamp-1 text-sm text-primary hover:underline"
                title={h.title || h.cve || h.vp_id}
              >
                {h.title || h.cve || h.vp_id}
              </Link>
              <div className="mt-0.5 flex flex-wrap items-center gap-1 text-[11px] text-muted-foreground">
                {h.cve && <span className="font-mono">{h.cve}</span>}
                <Tag tone={SEVERITY_TAG_TONE[sev] ?? 'neutral'}>{SEVERITY_LABELS[sev]}</Tag>
                {h.maturity && <MaturityPill tier={h.maturity} short />}
              </div>
            </div>
          )
        }
        return <span className="text-xs text-muted-foreground">情报 #{h.intel_id}</span>
      },
    },
  ]

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <SegmentedControl<HitFilter>
          ariaLabel="命中类型"
          value={matchType}
          onChange={(v) => {
            setMatchType(v)
            setPage(1)
          }}
          options={[
            { value: '', label: '全部' },
            { value: 'word', label: '词库命中' },
            { value: 'asset', label: '资产命中' },
          ]}
        />
        <Button
          size="small"
          icon={<RefreshCw className="h-3.5 w-3.5" />}
          loading={runMatch.isPending}
          onClick={() => runMatch.mutate()}
        >
          重算命中
        </Button>
        <span className="ml-auto text-xs text-muted-foreground">
          词库级与资产级命中统一记录；命中重算每 60 秒最多一次
        </span>
      </div>

      {hitsQuery.error ? (
        <div className="flex flex-wrap items-center gap-2 rounded-lg border border-destructive/40 bg-destructive/5 px-4 py-3 text-sm text-destructive">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          命中记录加载失败：{getErrorMessage(hitsQuery.error)}
          <Button type="link" size="small" onClick={() => hitsQuery.refetch()}>
            重试
          </Button>
        </div>
      ) : null}

      {!hitsQuery.isLoading && !hitsQuery.error && hits.length === 0 ? (
        <EmptyState
          icon={TagIcon}
          title="暂无命中记录"
          description="关注清单生效词库命中情报、或情报受影响组件命中资产组内站点的指纹时，这里会留下记录。"
          hints={[
            '到「关注清单」维护并启用我方产品词——词库级命中依赖生效词库',
            '带指纹的站点来自「信息收集」里资产组种子的扫描结果——资产级命中依赖站点指纹',
            '命中后可经订阅规则推送到飞书 / 钉钉等渠道',
          ]}
        />
      ) : (
        <div className="rounded-lg border">
          <Table<WatchHit>
            columns={columns}
            dataSource={hits}
            rowKey="id"
            loading={hitsQuery.isLoading}
            locale={{
              emptyText: <EmptyState title="暂无命中记录" className="border-0" />,
            }}
            pagination={{
              current: page,
              pageSize,
              total,
              showSizeChanger: true,
              onChange: (p, s) => {
                setPage(p)
                setPageSize(s)
              },
              showTotal: (t) => `共 ${t} 条命中`,
            }}
          />
        </div>
      )}
    </div>
  )
}

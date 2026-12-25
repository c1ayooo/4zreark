import { useState } from 'react'
import { Link } from 'react-router-dom'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, RefreshCw, Tag as TagIcon } from 'lucide-react'
import { Button, Table, Tooltip } from 'antd'
import type { TableProps } from 'antd'
import { watchApi, type WatchHit } from '@/api/watch'
import EmptyState from '@/components/common/EmptyState'
import SegmentedControl from '@/components/intel/SegmentedControl'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'
import { formatDate } from '@/lib/utils'

// 命中记录 Tab（/watch?tab=hits）：关注清单词库命中（word）与真实资产命中（asset）
// 统一列表，数据源 GET /watch/hits（api/watch.ts 的 watchApi.listHits，按当前账号隔离）。
// 注意：后端 ListHits 只回 id/intel_id/match_type/slug/word/evidence/matched_at（＋可选
// site_id/project_id），vp_id/title/severity/host 尚未反查回填（api/watch_handler.go
// ListHits 注释），所以「漏洞」列只在 vp_id 存在时才给 /intel/:vpId 链接，否则显示
// 情报 ID 占位——不编造跳转。

type HitFilter = '' | 'word' | 'asset'

/** 匹配类型 → 中文标签（match_type 枚举：word / asset） */
const MATCH_TYPE_LABELS: Record<string, string> = {
  word: '词库命中',
  asset: '资产命中',
}

function MatchTypeTag({ type }: { type: string }) {
  const isAsset = type === 'asset'
  return (
    <span
      className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-1.5 py-0.5 text-[11px] font-medium ${
        isAsset
          ? 'border-violet-200 bg-violet-50 text-violet-700 dark:border-violet-900 dark:bg-violet-950/50 dark:text-violet-300'
          : 'border-sky-200 bg-sky-50 text-sky-700 dark:border-sky-900 dark:bg-sky-950/50 dark:text-sky-300'
      }`}
    >
      <TagIcon size={10} />
      {MATCH_TYPE_LABELS[type] ?? type}
    </span>
  )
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

  // 手动重算命中：服务端 60s 节流（RunMatchThrottled），重算后刷新当前列表
  const runMatch = useMutation({
    mutationFn: watchApi.runMatch,
    onSuccess: (res) => {
      const d = res.data ?? {}
      toast({
        title: d.throttled ? '刚重算过（60 秒节流内），稍后再试' : '命中重算完成',
        description: d.throttled
          ? undefined
          : `词库命中 ${d.word ?? 0} 条 · 资产命中 ${d.asset ?? 0} 条`,
      })
      queryClient.invalidateQueries({ queryKey: ['watch', 'hits'] })
    },
    onError: (e) => toast({ title: '命中重算失败', description: getErrorMessage(e), variant: 'destructive' }),
  })

  const columns: TableProps<WatchHit>['columns'] = [
    {
      title: '时间',
      dataIndex: 'matched_at',
      width: 160,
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
      width: 110,
      render: (_, h) => (
        <Tooltip
          title={
            h.match_type === 'asset'
              ? '情报 CVE × 项目内站点的真实资产命中'
              : '情报标题/摘要与关注产品词库的词条命中'
          }
        >
          <MatchTypeTag type={h.match_type} />
        </Tooltip>
      ),
    },
    {
      title: '关联漏洞',
      dataIndex: 'vp_id',
      width: 260,
      render: (_, h) => {
        // vp_id/title 由后端反查回填后才可跳详情；当前接口未回填（watch_handler.go），
        // 只显示情报 ID 占位，不渲染假链接。
        if (h.vp_id) {
          return (
            <Link to={`/intel/${encodeURIComponent(h.vp_id)}`} className="text-sm text-primary hover:underline">
              {h.title || h.vp_id}
            </Link>
          )
        }
        return (
          <span className="text-xs text-muted-foreground" title="后端尚未回填情报编号（vp_id），暂无法跳转详情">
            情报 #{h.intel_id}
          </span>
        )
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
          description="关注清单里的产品词命中情报、或情报 CVE 命中项目内真实资产时，这里会留下记录。"
          hints={[
            '先到「关注清单」启用或添加分组与词条',
            '等情报同步一轮后点右上「重算命中」',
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

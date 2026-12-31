import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button, Modal, Segmented, Tag } from 'antd'
import { Eye, GitCompare, RefreshCw, Trash2 } from 'lucide-react'

import {
  siteSnapshotsApi,
  type SiteSnapshotDiff,
  type SiteSnapshotSummary,
} from '@/api/siteSnapshots'
import { useConfirm } from '@/components/common/confirm-provider'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'
import { cn, formatDate } from '@/lib/utils'

const PAGE_STEP = 20
const MAX_LIST = 100
const RAW_PREVIEW_LIMIT = 200_000

function shortHash(h?: string): string {
  if (!h) return '—'
  return h.length > 12 ? `${h.slice(0, 12)}…` : h
}

function statusColor(code: number): string {
  if (code >= 200 && code < 300) return 'green'
  if (code >= 300 && code < 400) return 'blue'
  if (code >= 400 && code < 500) return 'orange'
  if (code >= 500) return 'red'
  return 'default'
}

export default function SiteSnapshotPanel({ siteId }: { siteId: number }) {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()

  const [limit, setLimit] = useState(PAGE_STEP)
  const [selectedId, setSelectedId] = useState<number | null>(null)
  const [modalOpen, setModalOpen] = useState(false)
  const [viewMode, setViewMode] = useState<'diff' | 'text' | 'html'>('diff')

  const list = useQuery({
    queryKey: ['site-snapshots', siteId, limit],
    queryFn: () => siteSnapshotsApi.list(siteId, { limit, offset: 0 }),
    enabled: siteId > 0,
  })
  const items: SiteSnapshotSummary[] = list.data?.data?.items ?? []
  const total = list.data?.data?.total ?? items.length

  // 默认选中最新快照；列表刷新后若所选已不存在则回到最新
  useEffect(() => {
    if (items.length === 0) {
      setSelectedId(null)
      return
    }
    if (selectedId === null || !items.some((s) => s.id === selectedId)) {
      setSelectedId(items[0].id)
    }
  }, [items, selectedId])

  const selectedIndex = useMemo(
    () => items.findIndex((s) => s.id === selectedId),
    [items, selectedId]
  )
  const selected = selectedIndex >= 0 ? items[selectedIndex] : null
  const older = selectedIndex >= 0 ? items[selectedIndex + 1] ?? null : null

  const detail = useQuery({
    queryKey: ['site-snapshot-detail', siteId, selectedId],
    queryFn: () => siteSnapshotsApi.get(siteId, selectedId!),
    enabled: modalOpen && !!selectedId,
  })

  const diff = useQuery({
    queryKey: ['site-snapshot-diff', siteId, older?.id, selected?.id],
    queryFn: () => siteSnapshotsApi.diff(siteId, { from: older!.id, to: selected!.id }),
    enabled: !!selected && !!older,
  })

  const removeMutation = useMutation({
    mutationFn: (snapshotId: number) => siteSnapshotsApi.remove(siteId, snapshotId),
    onSuccess: () => {
      toast({ title: '快照已删除' })
      setModalOpen(false)
      queryClient.invalidateQueries({ queryKey: ['site-snapshots', siteId] })
    },
    onError: (e) => toast({ title: getErrorMessage(e, '删除快照失败'), variant: 'destructive' }),
  })

  const handleDelete = async (snap: SiteSnapshotSummary) => {
    const ok = await confirm({
      title: '删除这条快照？',
      description: `删除后无法恢复：${formatDate(snap.created_at)} · ${snap.url || ''}`,
      confirmText: '删除',
      cancelText: '取消',
      destructive: true,
    })
    if (ok) removeMutation.mutate(snap.id)
  }

  const openDetail = () => {
    if (!selected) return
    setViewMode('diff')
    setModalOpen(true)
  }

  if (list.isLoading) {
    return <div className="py-3 text-sm text-muted-foreground">正在加载页面快照…</div>
  }
  if (list.isError) {
    return (
      <div className="py-3 text-sm text-destructive">
        快照加载失败：{getErrorMessage(list.error, '请稍后重试')}
      </div>
    )
  }
  if (items.length === 0) {
    return (
      <div className="rounded-md border border-dashed px-3 py-4 text-sm text-muted-foreground">
        尚无历史快照。内容巡检每次抓取后自动保存一份页面快照（原始 HTML 截断 2MB、正文样本前 4KB，同内容版本去重），
        这里会显示快照时间线和相邻版本的正文差异。
      </div>
    )
  }

  const diffData: SiteSnapshotDiff | undefined = diff.data?.data
  const raw = detail.data?.data
  const rawShown = (raw?.raw_html || '').slice(0, RAW_PREVIEW_LIMIT)

  return (
    <div className="space-y-3">
      {/* 时间线（倒序：最新在左） */}
      <div className="flex gap-2 overflow-x-auto pb-1">
        {items.map((snap, idx) => {
          const active = snap.id === selectedId
          return (
            <button
              key={snap.id}
              type="button"
              onClick={() => setSelectedId(snap.id)}
              className={cn(
                'min-w-[150px] shrink-0 rounded-md border px-2.5 py-2 text-left text-xs transition-colors',
                active
                  ? 'border-primary bg-primary/5 ring-1 ring-primary'
                  : 'bg-background hover:bg-muted/50'
              )}
              title={snap.title || snap.url}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium tabular-nums">{formatDate(snap.created_at)}</span>
                {idx === 0 && <Tag color="blue" className="!m-0 !px-1 !text-[10px]">最新</Tag>}
              </div>
              <div className="mt-1 flex items-center gap-1.5">
                <Tag color={statusColor(snap.http_status)} className="!m-0 !px-1 !text-[10px]">
                  {snap.http_status || '—'}
                </Tag>
                {snap.changed && <Tag color="orange" className="!m-0 !px-1 !text-[10px]">正文有变化</Tag>}
                <span className="font-mono text-[10px] text-muted-foreground">{shortHash(snap.text_hash || snap.content_hash)}</span>
              </div>
              {snap.title && <div className="mt-1 truncate text-muted-foreground">{snap.title}</div>}
            </button>
          )
        })}
        {total > items.length && items.length < MAX_LIST && (
          <Button
            size="small"
            className="shrink-0 self-center"
            onClick={() => setLimit((n) => Math.min(MAX_LIST, n + PAGE_STEP))}
          >
            加载更多
          </Button>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
        <span>
          共 {total} 条快照，已加载 {items.length} 条（每站保留最近 50 条）
        </span>
        <Button
          size="small"
          icon={<RefreshCw className={cn('size-3.5', list.isFetching && 'animate-spin')} />}
          onClick={() =>
            queryClient.invalidateQueries({ queryKey: ['site-snapshots', siteId] })
          }
        >
          刷新
        </Button>
      </div>

      {selected && (
        <div className="rounded-md border bg-background">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b px-3 py-2">
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-sm font-medium">
                快照 #{selected.id}
                <span className="text-xs font-normal text-muted-foreground">
                  {formatDate(selected.created_at)}
                </span>
              </div>
              <div className="mt-0.5 truncate font-mono text-xs text-muted-foreground" title={selected.url}>
                {selected.url || '—'}
              </div>
            </div>
            <div className="flex items-center gap-1.5">
              <Button size="small" icon={<Eye className="size-3.5" />} onClick={openDetail}>
                回看正文 / 原始 HTML
              </Button>
              <Button
                size="small"
                danger
                icon={<Trash2 className="size-3.5" />}
                loading={removeMutation.isPending && removeMutation.variables === selected.id}
                onClick={() => handleDelete(selected)}
              >
                删除
              </Button>
            </div>
          </div>
          <div className="px-3 py-2">
            {!older ? (
              <div className="text-xs text-muted-foreground">
                这是已加载快照中最早的一条，没有更早的版本可对比。
              </div>
            ) : (
              <div className="space-y-2">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="inline-flex items-center gap-1 font-medium">
                    <GitCompare className="size-3.5" />
                    与上一版本对比
                  </span>
                  <span className="font-mono text-muted-foreground">
                    #{older.id} → #{selected.id}
                  </span>
                  {diffData && (
                    <>
                      <Tag color="green" className="!m-0">+{diffData.stats.add} 新增</Tag>
                      <Tag color="red" className="!m-0">-{diffData.stats.del} 删除</Tag>
                      <span className="text-muted-foreground">
                        相同 {diffData.stats.eq} 行{diffData.truncated ? '（内容较长，已截断）' : ''}
                      </span>
                    </>
                  )}
                </div>
                {diff.isLoading ? (
                  <div className="py-3 text-xs text-muted-foreground">正在计算正文差异…</div>
                ) : diff.isError ? (
                  <div className="py-2 text-xs text-destructive">
                    差异计算失败：{getErrorMessage(diff.error, '请稍后重试')}
                  </div>
                ) : diffData && diffData.lines.length > 0 ? (
                  <DiffLines lines={diffData.lines} />
                ) : (
                  <div className="py-2 text-xs text-muted-foreground">
                    两次快照的正文内容完全一致，没有行级差异。
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      <Modal
        open={modalOpen}
        onCancel={() => setModalOpen(false)}
        title={selected ? `页面快照 #${selected.id} · ${formatDate(selected.created_at)}` : '页面快照'}
        width={920}
        footer={null}
        destroyOnClose
      >
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <Segmented
              size="small"
              value={viewMode}
              onChange={(v) => setViewMode(v as 'diff' | 'text' | 'html')}
              options={[
                { value: 'diff', label: '与上一版本差异' },
                { value: 'text', label: '正文样本' },
                { value: 'html', label: '原始 HTML' },
              ]}
            />
            {selected && (
              <span className="font-mono text-xs text-muted-foreground" title={selected.url}>
                {selected.url}
              </span>
            )}
            {selected && raw && (
              <span className="ml-auto text-xs text-muted-foreground">
                {raw.http_status ? `HTTP ${raw.http_status} · ` : ''}
                {raw.title || '无标题'}
              </span>
            )}
          </div>
          {detail.isLoading ? (
            <div className="py-16 text-center text-sm text-muted-foreground">正在加载快照内容…</div>
          ) : detail.isError ? (
            <div className="py-8 text-sm text-destructive">
              快照内容加载失败：{getErrorMessage(detail.error, '请稍后重试')}
            </div>
          ) : viewMode === 'diff' ? (
            !older ? (
              <div className="py-10 text-center text-sm text-muted-foreground">没有更早的版本可对比。</div>
            ) : diffData ? (
              <div className="space-y-2">
                <div className="flex gap-2 text-xs">
                  <Tag color="green">+{diffData.stats.add} 新增</Tag>
                  <Tag color="red">-{diffData.stats.del} 删除</Tag>
                  <span className="text-muted-foreground">相同 {diffData.stats.eq} 行</span>
                </div>
                <DiffLines lines={diffData.lines} maxHeight="55vh" />
              </div>
            ) : (
              <div className="py-10 text-center text-sm text-muted-foreground">正在计算差异…</div>
            )
          ) : viewMode === 'text' ? (
            <pre className="max-h-[55vh] overflow-auto whitespace-pre-wrap break-words rounded-md border bg-muted/30 p-3 font-mono text-xs">
              {raw?.text_sample || '（空）'}
            </pre>
          ) : (
            <div className="space-y-1">
              <textarea
                readOnly
                value={rawShown || '（空）'}
                className="h-[55vh] w-full resize-none rounded-md border bg-muted/30 p-3 font-mono text-xs"
                spellCheck={false}
              />
              {raw && raw.raw_html.length > RAW_PREVIEW_LIMIT && (
                <div className="text-xs text-muted-foreground">
                  原始 HTML 较长，仅展示前 {Math.round(RAW_PREVIEW_LIMIT / 1024)} KB / 共{' '}
                  {Math.round(raw.raw_html.length / 1024)} KB
                </div>
              )}
            </div>
          )}
        </div>
      </Modal>
    </div>
  )
}

function DiffLines({
  lines,
  maxHeight = '260px',
}: {
  lines: SiteSnapshotDiff['lines']
  maxHeight?: string
}) {
  if (lines.length === 0) return null
  return (
    <div className="overflow-auto rounded-md border font-mono text-[11px] leading-5" style={{ maxHeight }}>
      <table className="w-full border-collapse">
        <tbody>
          {lines.map((line, idx) => (
            <tr
              key={idx}
              className={cn(
                line.type === 'add' && 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
                line.type === 'del' && 'bg-red-500/10 text-red-700 dark:text-red-300',
                line.type === 'eq' && 'text-muted-foreground'
              )}
            >
              <td className="w-10 select-none border-r px-1 text-right align-top opacity-60">
                {line.old_line || ''}
              </td>
              <td className="w-10 select-none border-r px-1 text-right align-top opacity-60">
                {line.new_line || ''}
              </td>
              <td className="w-4 select-none px-1 align-top">
                {line.type === 'add' ? '+' : line.type === 'del' ? '-' : ' '}
              </td>
              <td className="whitespace-pre-wrap break-all px-2 py-0 align-top">{line.text || ' '}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

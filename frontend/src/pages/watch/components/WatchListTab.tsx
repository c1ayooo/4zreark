import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, ArrowUpRight, Check, Download, Layers, Plus, Target, User } from 'lucide-react'
import {
  watchApi,
  type UserWatchGroup,
  type WatchMode,
  type WatchOverview,
  type WatchProductGroup,
  type WatchWord,
} from '@/api/watch'
import { SegmentedControl, Tag } from '@/components/intel'
import ProductGroupCard from './ProductGroupCard'
import CustomGroupFormModal from './CustomGroupFormModal'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'
import { useConfirm } from '@/components/common/confirm-provider'
import { useDebouncedValue } from '@/hooks/useDebouncedValue'
import { cn } from '@/lib/utils'

// 关注产品清单 Tab（docs/UI-DESIGN.md §6.4.1，原型 P07）：
// 清单状态卡（生效模式三选一单选卡 ＋ 内置/自定义分段）→ 分类芯片条 → 两列分组网格。
// 关注清单是当前账号私有数据；启停、复制、导出均为显式动作，批量与导出走二次确认。

const MODE_LABELS: Record<WatchMode, string> = {
  builtin: '系统内置',
  custom: '仅用我的',
  both: '内置 + 我的',
}

const MODE_CARDS: { value: WatchMode; name: string; desc: string }[] = [
  {
    value: 'builtin',
    name: '系统内置',
    desc: '直接使用平台维护的精选产品词库，可按需开关分组',
  },
  {
    value: 'custom',
    name: '仅用我的',
    desc: '仅匹配当前账号自行添加或导入的产品清单',
  },
  {
    value: 'both',
    name: '内置 + 我的',
    desc: '合并系统内置与我的自定义清单，同名以自定义优先',
  },
]

/** 生效模式说明行（P07 固定文案） */
const MODE_HINT =
  '内置中英文/拼音双向扩展与短词边界防误报引擎，按当前账号独立生效，自动标亮「命中我方资产」并支持订阅规则联动推送。'

function matchesQuery(name: string, words: string[], q: string): boolean {
  if (!q) return true
  const needle = q.toLowerCase()
  return (
    name.toLowerCase().includes(needle) ||
    words.some((w) => w.toLowerCase().includes(needle))
  )
}

/** 内置组词条是 {word, word_type}，自定义组词条是 string：统一取词面 */
function toWords(ws: (WatchWord | string)[]): string[] {
  return ws.map((w) => (typeof w === 'string' ? w : w.word))
}

/** 单选圆点：选中为白底黑勾（§6.4.1） */
function RadioDot({ selected }: { selected: boolean }) {
  return selected ? (
    <span className="flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-inverse">
      <Check className="h-3 w-3 text-inverse-fg" strokeWidth={3} />
    </span>
  ) : (
    <span className="h-4 w-4 shrink-0 rounded-full border border-line-strong" />
  )
}

export default function WatchListTab() {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()

  const overview = useQuery({ queryKey: ['watch', 'overview'], queryFn: watchApi.overview })
  const ov: WatchOverview | undefined = overview.data?.data

  const [seg, setSeg] = useState<'builtin' | 'custom'>('builtin')
  const [category, setCategory] = useState('')
  const [rawQ, setRawQ] = useState('')
  const q = useDebouncedValue(rawQ, 200)

  // 新建 / 编辑自定义产品（F1）：同一弹窗两种态；保存成功后切到「我的自定义产品」分段
  const [formOpen, setFormOpen] = useState(false)
  const [editingGroup, setEditingGroup] = useState<UserWatchGroup | null>(null)
  const openCreate = () => {
    setEditingGroup(null)
    setFormOpen(true)
  }
  const openEdit = (g: UserWatchGroup) => {
    setEditingGroup(g)
    setFormOpen(true)
  }

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['watch'] })
    queryClient.invalidateQueries({ queryKey: ['sub'] })
  }

  const modeMutation = useMutation({
    mutationFn: (mode: WatchMode) => watchApi.updateSettings(mode),
    onSuccess: () => {
      toast({ title: '生效模式已更新', description: '命中将在后台重算' })
      invalidate()
    },
    onError: (e) => toast({ title: '保存生效模式失败', description: getErrorMessage(e, '请稍后重试'), variant: 'destructive' }),
  })

  // 内置组走启停接口；自定义组更新需整单回传（PUT /watch/custom/:slug）
  const setGroupEnabledFor = async (slug: string, builtin: boolean, enabled: boolean) => {
    if (builtin) {
      await watchApi.setGroupEnabled(slug, enabled)
      return
    }
    const g = ov?.custom_groups.find((x) => x.slug === slug)
    await watchApi.updateCustom(slug, {
      name: g?.name ?? slug,
      category: g?.category ?? '',
      path_label: g?.path_label ?? '',
      words: g?.words ?? [],
      enabled,
    })
  }

  const toggleMutation = useMutation({
    mutationFn: async ({ slug, builtin, enabled }: { slug: string; builtin: boolean; enabled: boolean }) => {
      await setGroupEnabledFor(slug, builtin, enabled)
      return { enabled }
    },
    onSuccess: ({ enabled }) => {
      toast({ title: enabled ? '分组已启用' : '分组已停用', description: '命中将在后台重算' })
      invalidate()
    },
    onError: (e) => toast({ title: '分组启停失败', description: getErrorMessage(e, '请稍后重试'), variant: 'destructive' }),
  })

  const copyMutation = useMutation({
    mutationFn: (slug: string) => watchApi.copyBuiltin(slug),
    onSuccess: () => {
      toast({ title: '已复制为自定义分组', description: '在「我的自定义产品」中可修改词条后启用；命中将在后台重算' })
      invalidate()
    },
    onError: (e) => toast({ title: '复制失败', description: getErrorMessage(e, '请稍后重试'), variant: 'destructive' }),
  })

  const deleteMutation = useMutation({
    mutationFn: (slug: string) => watchApi.deleteCustom(slug),
    onSuccess: () => {
      toast({ title: '自定义分组已删除', description: '命中将在后台重算' })
      invalidate()
    },
    onError: (e) => toast({ title: '删除失败', description: getErrorMessage(e, '请稍后重试'), variant: 'destructive' }),
  })

  const bulkMutation = useMutation({
    mutationFn: async ({ enabled, slugs }: { enabled: boolean; slugs: string[] }) => {
      const results = await Promise.allSettled(
        slugs.map((slug) => setGroupEnabledFor(slug, seg === 'builtin', enabled))
      )
      const failed = results.filter((r) => r.status === 'rejected').length
      return { total: slugs.length, failed }
    },
    onSuccess: ({ total, failed }) => {
      if (failed === 0) {
        toast({ title: `已完成 ${total} 个分组的批量操作`, description: '命中将在后台重算' })
      } else {
        toast({ title: `${total} 个分组中 ${failed} 个操作失败`, variant: 'destructive' })
      }
      invalidate()
    },
  })

  const categories = useMemo(() => {
    const source = seg === 'builtin' ? (ov?.builtin_groups ?? []) : (ov?.custom_groups ?? [])
    const counts = new Map<string, number>()
    source.forEach((g) => counts.set(g.category || '未分类', (counts.get(g.category || '未分类') ?? 0) + 1))
    return Array.from(counts.entries()).map(([name, count]) => ({ name, count }))
  }, [seg, ov])

  const groups: (WatchProductGroup | UserWatchGroup)[] =
    seg === 'builtin' ? (ov?.builtin_groups ?? []) : (ov?.custom_groups ?? [])
  const filtered = groups.filter(
    (g) =>
      (!category || (g.category || '未分类') === category) &&
      matchesQuery(g.name, toWords(g.words), q)
  )

  const exportConfig = async () => {
    if (!ov) return
    const ok = await confirm({
      title: '导出当前账号的关注清单配置？',
      description: '导出为本地 JSON 文件（生效模式、内置分组启停、自定义词条），不含任何凭据。',
    })
    if (!ok) return
    const payload = {
      exported_at: new Date().toISOString(),
      mode: ov.mode,
      builtin_enabled: ov.builtin_groups.filter((g) => g.enabled).map((g) => g.slug),
      custom_groups: ov.custom_groups.map((g) => ({
        name: g.name,
        category: g.category,
        path_label: g.path_label,
        words: g.words,
        enabled: g.enabled,
      })),
    }
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `watch-config-${new Date().toISOString().slice(0, 10)}.json`
    a.click()
    URL.revokeObjectURL(url)
    toast({ title: '配置已导出' })
  }

  if (overview.isPending) {
    return (
      <div className="space-y-3">
        <div className="h-[190px] animate-pulse rounded-card bg-s4 motion-reduce:animate-none" />
        <div className="h-10 animate-pulse rounded-ctl bg-s4 motion-reduce:animate-none" />
        <div className="grid gap-3 md:grid-cols-2">
          <div className="h-[150px] animate-pulse rounded-card bg-s4 motion-reduce:animate-none" />
          <div className="h-[150px] animate-pulse rounded-card bg-s4 motion-reduce:animate-none" />
        </div>
      </div>
    )
  }

  if (overview.isError || !ov) {
    return (
      <div className="rounded-card border border-line bg-s1 px-4 py-10 text-center text-xs text-ink-4">
        关注清单加载失败：{getErrorMessage(overview.error, '请稍后重试')}
        <button
          type="button"
          onClick={() => overview.refetch()}
          className="ml-2 text-ink-1 underline underline-offset-2"
        >
          重试
        </button>
      </div>
    )
  }

  const emptyWarning =
    ov.mode === 'custom'
      ? '当前生效词库为空——模式是「仅用我的」，但还没有启用的自定义产品，情报页的「命中我方」不会出现任何词库级命中。'
      : '当前生效词库为空——内置产品分组已全部停用，情报页的「命中我方」不会出现任何词库级命中。'

  return (
    <div className="space-y-3">
      {/* 新建 / 编辑自定义产品弹窗（新建与编辑共用） */}
      <CustomGroupFormModal
        open={formOpen}
        editing={editingGroup}
        categories={ov.categories.map((c) => c.category)}
        onClose={() => setFormOpen(false)}
        onSaved={() => setSeg('custom')}
      />

      {/* —— 清单状态卡 —— */}
      <section className="rounded-card border border-line bg-s1 p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <Target className="h-4 w-4 shrink-0 text-warn-icon" aria-hidden />
            <h3 className="text-sm font-semibold text-ink-1">我的关注产品清单</h3>
            <Tag tone="core">
              生效模式：{MODE_LABELS[ov.mode]} · {ov.stats.effective_groups} 组 /{' '}
              {ov.stats.effective_words} 词
            </Tag>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            <Link
              to="/intel?mine=true"
              className="inline-flex h-7 items-center gap-1 rounded-ctl border border-line bg-s1 px-2.5 text-xs text-ink-3 transition-colors hover:bg-s2"
            >
              查看命中漏洞
              <ArrowUpRight className="h-3.5 w-3.5" />
            </Link>
            <button
              type="button"
              onClick={exportConfig}
              className="inline-flex h-7 items-center gap-1 rounded-ctl border border-line bg-s1 px-2.5 text-xs text-ink-3 transition-colors hover:bg-s2"
            >
              <Download className="h-3.5 w-3.5" />
              导出配置
            </button>
          </div>
        </div>
        <p className="mt-2 text-xs leading-5 text-ink-4">{MODE_HINT}</p>

        {/* 生效词库为空＝「命中我方」词库级必然为空，这是最容易让用户困惑的坑，醒目警示（琥珀非 destructive） */}
        {ov.stats.effective_words === 0 && (
          <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-2 rounded-ctl border border-warn bg-transparent px-3 py-2 text-xs leading-5 text-warn-text">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-warn-icon" aria-hidden />
            <span className="min-w-0 flex-1">{emptyWarning}</span>
            <button
              type="button"
              onClick={openCreate}
              className="inline-flex h-7 shrink-0 items-center gap-1 rounded-ctl bg-inverse px-2.5 text-xs font-medium text-inverse-fg transition-opacity hover:opacity-90"
            >
              <Plus className="h-3.5 w-3.5" />
              新建自定义产品
            </button>
            {ov.mode !== 'builtin' && (
              <button
                type="button"
                disabled={modeMutation.isPending}
                onClick={() => modeMutation.mutate('builtin')}
                className="inline-flex h-7 shrink-0 items-center rounded-ctl border border-warn bg-transparent px-2.5 text-xs text-warn-text transition-colors hover:bg-s2 disabled:cursor-wait disabled:opacity-60"
              >
                改用系统内置
              </button>
            )}
          </div>
        )}

        {/* 生效模式三选一（单选卡片） */}
        <div className="mt-3 grid gap-2.5 md:grid-cols-3" role="radiogroup" aria-label="生效模式">
          {MODE_CARDS.map((card) => {
            const selected = ov.mode === card.value
            return (
              <button
                key={card.value}
                type="button"
                role="radio"
                aria-checked={selected}
                disabled={modeMutation.isPending}
                onClick={() => !selected && modeMutation.mutate(card.value)}
                className={cn(
                  'flex items-start gap-2.5 rounded-ctl border p-3 text-left transition-colors disabled:cursor-wait',
                  selected ? 'border-ink-1 bg-s3' : 'border-line bg-s1 hover:bg-s2'
                )}
              >
                <RadioDot selected={selected} />
                <span className="min-w-0">
                  <span className="flex items-center gap-1.5">
                    <span className="text-[13px] font-semibold text-ink-1">{card.name}</span>
                    {selected && <Tag tone="inverse">当前生效</Tag>}
                  </span>
                  <span className="mt-1 block text-xs leading-4 text-ink-4">{card.desc}</span>
                </span>
              </button>
            )
          })}
        </div>

        <div className="mt-3 border-t border-line-soft pt-3">
          <SegmentedControl<'builtin' | 'custom'>
            ariaLabel="清单来源"
            value={seg}
            onChange={(v) => {
              setSeg(v)
              setCategory('')
            }}
            options={[
              {
                value: 'builtin',
                label: (
                  <span className="inline-flex items-center gap-1">
                    <Layers className="h-3.5 w-3.5" />
                    系统内置产品库
                  </span>
                ),
                count: ov.stats.group_total,
              },
              {
                value: 'custom',
                label: (
                  <span className="inline-flex items-center gap-1">
                    <User className="h-3.5 w-3.5" />
                    我的自定义产品
                  </span>
                ),
                count: ov.custom_groups.length,
              },
            ]}
          />
          {seg === 'builtin' && (
            <span className="ml-2 text-xs text-ink-5">
              已启用 {ov.stats.builtin_enabled_groups} / {ov.stats.group_total}
            </span>
          )}
          {seg === 'custom' && (
            <span className="ml-2 text-xs text-ink-5">
              已启用 {ov.stats.custom_enabled_groups} / {ov.custom_groups.length}
            </span>
          )}
        </div>
      </section>

      {/* —— 分类芯片条 ＋ 批量动作 ＋ 搜索 —— */}
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          aria-pressed={!category}
          onClick={() => setCategory('')}
          className={cn(
            'inline-flex h-7 items-center gap-1 rounded-chip border px-2.5 text-xs transition-colors',
            !category
              ? 'border-inverse bg-inverse text-inverse-fg'
              : 'border-line bg-s1 text-ink-3 hover:bg-s2'
          )}
        >
          全部分类
          <span className="tabular-nums">({seg === 'builtin' ? ov.stats.group_total : ov.custom_groups.length})</span>
        </button>
        {categories.map((c) => {
          const active = category === c.name
          return (
            <button
              key={c.name}
              type="button"
              aria-pressed={active}
              onClick={() => setCategory(active ? '' : c.name)}
              className={cn(
                'inline-flex h-7 items-center gap-1 rounded-chip border px-2.5 text-xs transition-colors',
                active
                  ? 'border-inverse bg-inverse text-inverse-fg'
                  : 'border-line bg-s1 text-ink-3 hover:bg-s2'
              )}
            >
              {c.name}
              <span className="tabular-nums">({c.count})</span>
            </button>
          )
        })}
        <div className="ml-auto flex items-center gap-2">
          <button
            type="button"
            disabled={bulkMutation.isPending || filtered.length === 0}
            onClick={async () => {
              const ok = await confirm({
                title: `启用当前可见的 ${filtered.length} 个分组？`,
              })
              if (ok) bulkMutation.mutate({ enabled: true, slugs: filtered.map((g) => g.slug) })
            }}
            className="inline-flex h-7 items-center rounded-ctl border border-line bg-s1 px-2.5 text-xs text-ink-3 transition-colors hover:bg-s2 disabled:cursor-not-allowed disabled:opacity-50"
          >
            全部启用
          </button>
          <button
            type="button"
            disabled={bulkMutation.isPending || filtered.length === 0}
            onClick={async () => {
              const ok = await confirm({
                title: `停用当前可见的 ${filtered.length} 个分组？`,
                description: '停用后这些产品不再参与「命中我方资产」匹配，可随时重新启用。',
                destructive: true,
              })
              if (ok) bulkMutation.mutate({ enabled: false, slugs: filtered.map((g) => g.slug) })
            }}
            className="inline-flex h-7 items-center rounded-ctl border border-poison bg-s1 px-2.5 text-xs text-poison-text transition-colors hover:bg-poison-bg disabled:cursor-not-allowed disabled:opacity-50"
          >
            全部停用
          </button>
          <input
            value={rawQ}
            onChange={(e) => setRawQ(e.target.value)}
            placeholder="检索内置分组或产品…"
            className="h-7 w-52 rounded-ctl border border-line bg-page px-2.5 text-xs text-ink-3 placeholder:text-ink-6 focus:border-line-strong focus:outline-none"
          />
          <button
            type="button"
            onClick={openCreate}
            className="inline-flex h-7 shrink-0 items-center gap-1 rounded-ctl bg-inverse px-2.5 text-xs font-medium text-inverse-fg transition-opacity hover:opacity-90"
          >
            <Plus className="h-3.5 w-3.5" />
            新建自定义产品
          </button>
        </div>
      </div>

      {/* —— 分组网格（两列 ProductGroupCard） —— */}
      {filtered.length === 0 ? (
        seg === 'custom' ? (
          <div className="rounded-card border border-dashed border-line bg-s1 px-4 py-10 text-center">
            <p className="text-xs leading-5 text-ink-5">
              还没有自定义产品分组；在内置分组上点「复制为自定义」即可创建可自由编辑的副本，或直接新建一个。
            </p>
            <button
              type="button"
              onClick={openCreate}
              className="mt-3 inline-flex h-8 items-center gap-1.5 rounded-ctl bg-inverse px-3 text-xs font-medium text-inverse-fg transition-opacity hover:opacity-90"
            >
              <Plus className="h-4 w-4" />
              新建自定义产品
            </button>
          </div>
        ) : (
          <div className="rounded-card border border-dashed border-line bg-s1 px-4 py-10 text-center text-xs text-ink-5">
            当前筛选条件下没有分组，换个分类或清空检索词试试。
          </div>
        )
      ) : (
        <div className="grid gap-3 md:grid-cols-2">
          {filtered.map((g) => {
            return (
              <ProductGroupCard
                key={g.slug}
                name={g.name}
                pathLabel={g.path_label}
                builtin={seg === 'builtin'}
                core={g.core}
                words={toWords(g.words)}
                enabled={g.enabled}
                hitCount={seg === 'builtin' ? (g as WatchProductGroup).hit_count : 0}
                busy={
                  toggleMutation.isPending ||
                  copyMutation.isPending ||
                  deleteMutation.isPending ||
                  modeMutation.isPending
                }
                onToggle={(enabled) =>
                  toggleMutation.mutate({ slug: g.slug, builtin: seg === 'builtin', enabled })
                }
                onEdit={seg === 'custom' ? () => openEdit(g as UserWatchGroup) : undefined}
                onCopy={
                  seg === 'builtin'
                    ? async () => {
                        const ok = await confirm({
                          title: `把「${g.name}」复制为自定义分组？`,
                          description: '将创建一份词条相同的 usr- 前缀副本，可自由修改；不影响内置分组。',
                        })
                        if (ok) copyMutation.mutate(g.slug)
                      }
                    : undefined
                }
                onDelete={
                  seg === 'custom'
                    ? async () => {
                        const ok = await confirm({
                          title: `删除自定义分组「${g.name}」？`,
                          destructive: true,
                        })
                        if (ok) deleteMutation.mutate(g.slug)
                      }
                    : undefined
                }
              />
            )
          })}
        </div>
      )}
    </div>
  )
}

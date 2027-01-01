import { useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Folder, Globe, ListTodo, Search, Shield, type LucideIcon } from 'lucide-react'
import { intelV2Api } from '@/api/intelV2'
import { assetApi, type AssetPage } from '@/api/assets'
import { taskApi, type Task } from '@/api/tasks'
import { projectApi, type Project } from '@/api/projects'
import { useDebouncedValue } from '@/hooks/useDebouncedValue'
import { cn } from '@/lib/utils'

// ⌘K 命令面板（UI-DESIGN §3 顶栏 / §10 键盘）：页头无外框输入 + ⌘K 键帽，
// 输入防抖 300ms 后并行查四路（参数名以各 api/*.ts 与后端 handler 为准）：
//   漏洞情报  GET /intel?q=            （intelV2Api.list，服务端过滤）
//   站点资产  GET /assets?q=&kind=site （assetApi.list，服务端过滤；kind=site 保证返回站点行）
//   任务      GET /tasks?page_size=20  （taskApi.getTasks；后端列表无 q 参数，取回后前端按名称/ID 过滤）
//   项目      GET /projects            （projectApi.list；无 q 参数，前端按名称/编码过滤）
// 分组各 ≤5 条；↑↓ 跨组选择、Enter 跳转（情报→/intel/:vpId，站点→/assets/:id、
// 其余→/assets?q=，任务→/tasks/:id，项目→/projects/:id）、Esc 关闭、⌘K/Ctrl+K 聚焦。

/** 每组最多返回的条数（UI-DESIGN §10：分组各 ≤5 条） */
const GROUP_LIMIT = 5
/** 任务/项目列表的拉取上限：后端不支持 q 过滤，取回一页后前端本地筛 */
const LIST_FETCH_LIMIT = 20

interface PaletteItem {
  key: string
  label: string
  hint?: string
  icon: LucideIcon
  go: () => void
}

interface PaletteGroup {
  label: string
  items: PaletteItem[]
}

export default function CommandPalette() {
  const navigate = useNavigate()
  const rootRef = useRef<HTMLDivElement>(null)
  const panelRef = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const [rawQ, setRawQ] = useState('')
  const [open, setOpen] = useState(false)
  const [active, setActive] = useState(0)
  const shortcutLabel = typeof navigator !== 'undefined' && /Mac|iPhone|iPad|iPod/i.test(navigator.platform) ? '⌘K' : 'Ctrl K'
  // 输入防抖 300ms 后才发起检索（与情报列表筛选一致的节奏）
  const q = useDebouncedValue(rawQ.trim(), 300)

  // —— 四路并行查询：intel/assets 带 q 服务端过滤；tasks/projects 拉列表前端过滤 ——
  const intelQ = useQuery({
    queryKey: ['commandPalette', 'intel', q],
    queryFn: () => intelV2Api.list({ q, pageSize: GROUP_LIMIT }),
    enabled: open && q !== '',
  })
  const assetsQ = useQuery({
    queryKey: ['commandPalette', 'assets', q],
    queryFn: () => assetApi.list({ q, kind: 'site', page: 1, page_size: GROUP_LIMIT }),
    enabled: open && q !== '',
  })
  const tasksQ = useQuery({
    queryKey: ['commandPalette', 'tasks'],
    queryFn: () => taskApi.getTasks({ page: 1, pageSize: LIST_FETCH_LIMIT }),
    enabled: open && rawQ.trim() !== '',
    staleTime: 30_000,
  })
  const projectsQ = useQuery({
    queryKey: ['commandPalette', 'projects'],
    queryFn: () => projectApi.list(),
    enabled: open && rawQ.trim() !== '',
    staleTime: 30_000,
  })

  // —— 分组构建（每组截断到 5 条） ——
  const groups = useMemo<PaletteGroup[]>(() => {
    const needle = q.toLowerCase()
    const out: PaletteGroup[] = []

    const intelItems: PaletteItem[] = (intelQ.data?.items ?? [])
      .slice(0, GROUP_LIMIT)
      .map((it) => {
        const ref = it.vp_id ?? it.unique_key
        return {
          key: `intel-${ref}`,
          label: it.title,
          hint: ref,
          icon: Shield,
          go: () => navigate(`/intel/${encodeURIComponent(ref)}`),
        }
      })
    if (intelItems.length > 0) out.push({ label: '漏洞情报', items: intelItems })

    const assetRows: AssetPage['items'] = assetsQ.data?.data?.items ?? []
    const assetItems: PaletteItem[] = assetRows.slice(0, GROUP_LIMIT).map((row) => {
      // 站点行带数值 id → /assets/:id；其余形态（域/IP/记录）回列表页带 q
      const siteId = typeof (row as { id?: unknown }).id === 'number' ? (row as { id: number }).id : null
      const label =
        ('host' in row && typeof row.host === 'string' && row.host) ||
        ('ip' in row && typeof row.ip === 'string' && row.ip) ||
        ('value' in row && typeof row.value === 'string' && row.value) ||
        (siteId != null ? `站点 #${siteId}` : '未知资产')
      const title = 'title' in row && typeof row.title === 'string' ? row.title : ''
      return {
        key: `asset-${siteId ?? label}`,
        label,
        hint: title || (siteId != null ? `站点 #${siteId}` : undefined),
        icon: Globe,
        go: () => navigate(siteId != null ? `/assets/${siteId}` : `/assets?q=${encodeURIComponent(q)}`),
      }
    })
    if (assetItems.length > 0) out.push({ label: '站点资产', items: assetItems })

    const matchTask = (t: Task) =>
      needle !== '' &&
      (t.name.toLowerCase().includes(needle) || t.id.toLowerCase().includes(needle))
    const taskItems: PaletteItem[] = (tasksQ.data?.data?.list ?? [])
      .filter(matchTask)
      .slice(0, GROUP_LIMIT)
      .map((t) => ({
        key: `task-${t.id}`,
        label: t.name,
        hint: `任务 · ${t.status}`,
        icon: ListTodo,
        go: () => navigate(`/tasks/${encodeURIComponent(t.id)}`),
      }))
    if (taskItems.length > 0) out.push({ label: '任务', items: taskItems })

    const matchProject = (p: Project) =>
      needle !== '' &&
      (p.name.toLowerCase().includes(needle) || p.code.toLowerCase().includes(needle))
    const projectItems: PaletteItem[] = (projectsQ.data?.data ?? [])
      .filter(matchProject)
      .slice(0, GROUP_LIMIT)
      .map((p) => ({
        key: `project-${p.id}`,
        label: p.name,
        hint: p.code,
        icon: Folder,
        go: () => navigate(`/projects/${p.id}`),
      }))
    if (projectItems.length > 0) out.push({ label: '资产组', items: projectItems })

    return out
  }, [q, intelQ.data, assetsQ.data, tasksQ.data, projectsQ.data, navigate])

  const items = useMemo(() => groups.flatMap((g) => g.items), [groups])
  const activeIndex = items.length === 0 ? -1 : Math.min(active, items.length - 1)
  const searching = q !== '' && (intelQ.isPending || assetsQ.isPending || tasksQ.isPending || projectsQ.isPending)
  const noResults =
    q !== '' &&
    !searching &&
    items.length === 0 &&
    [intelQ, assetsQ, tasksQ, projectsQ].every((r) => !r.isPending)

  // 输入变化时选中项回到第一行
  useEffect(() => {
    setActive(0)
  }, [q])

  // 选中项滚入可视区
  useEffect(() => {
    if (!open) return
    panelRef.current?.querySelector('[data-active="true"]')?.scrollIntoView({ block: 'nearest' })
  }, [activeIndex, open])

  // ⌘K / Ctrl+K 聚焦并展开；点击面板外关闭（Esc 在输入框键盘事件里处理）
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        inputRef.current?.focus()
        inputRef.current?.select()
        setOpen(true)
      }
    }
    const onMouseDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) setOpen(false)
    }
    window.addEventListener('keydown', onKey)
    document.addEventListener('mousedown', onMouseDown)
    return () => {
      window.removeEventListener('keydown', onKey)
      document.removeEventListener('mousedown', onMouseDown)
    }
  }, [])

  function closePanel() {
    setOpen(false)
    inputRef.current?.blur()
  }

  function jumpTo(item: PaletteItem | undefined) {
    if (!item) return
    closePanel()
    item.go()
  }

  function onKeyDown(e: React.KeyboardEvent<HTMLInputElement>) {
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      setOpen(true)
      if (items.length === 0) return
      setActive(() => (activeIndex + 1) % items.length)
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      if (items.length === 0) return
      setActive(() => (activeIndex - 1 + items.length) % items.length)
    } else if (e.key === 'Enter') {
      e.preventDefault()
      jumpTo(items[activeIndex])
    } else if (e.key === 'Escape') {
      // 第一段 Esc 收起结果面板，再按失焦
      if (open) {
        e.preventDefault()
        setOpen(false)
      } else {
        inputRef.current?.blur()
      }
    }
  }

  let flatIdx = -1

  return (
    <div ref={rootRef} className="relative hidden w-full min-w-0 max-w-[420px] sm:block">
      <div className="group flex h-8 items-center gap-2 rounded-ctl px-2 transition-colors focus-within:bg-s3 hover:bg-s3">
        <Search className="h-4 w-4 shrink-0 text-ink-4" />
        <input
          ref={inputRef}
          value={rawQ}
          onChange={(e) => {
            setRawQ(e.target.value)
            setOpen(true)
          }}
          onFocus={() => {
            if (rawQ.trim() !== '') setOpen(true)
          }}
          onKeyDown={onKeyDown}
          placeholder="搜索 CVE、组件、接口路径或漏洞标题…"
          className="min-w-0 flex-1 bg-transparent text-[13px] text-ink-2 outline-none placeholder:text-[#787878]"
          aria-label="全局搜索"
          role="combobox"
          aria-expanded={open && q !== ''}
          aria-controls="command-palette-panel"
          aria-autocomplete="list"
        />
        <kbd className="hidden shrink-0 rounded-chip border border-line bg-s2 px-1.5 text-[11px] leading-4 text-ink-5 sm:block">
          {shortcutLabel}
        </kbd>
      </div>

      {/* 结果面板：四组并排展示，每组 ≤5 条；键盘 ↑↓ 跨组选择 */}
      {open && q !== '' && (
        <div
          id="command-palette-panel"
          ref={panelRef}
          role="listbox"
          aria-label="全局搜索结果"
          className="absolute left-0 right-0 top-full z-50 mt-1.5 max-h-[420px] overflow-y-auto rounded-card border border-line bg-s1 shadow-lg"
        >
          {groups.map((g) => (
            <div key={g.label}>
              <div className="sticky top-0 border-b border-line-soft bg-s2 px-3 py-1.5 text-[11px] font-medium leading-4 text-ink-5">
                {g.label}
              </div>
              {g.items.map((item) => {
                flatIdx += 1
                const idx = flatIdx
                const isActive = idx === activeIndex
                const Icon = item.icon
                return (
                  <button
                    key={item.key}
                    type="button"
                    role="option"
                    aria-selected={isActive}
                    data-active={isActive || undefined}
                    onMouseDown={(e) => {
                      // mousedown 抢在 input blur 之前完成跳转
                      e.preventDefault()
                      jumpTo(item)
                    }}
                    onMouseEnter={() => setActive(idx)}
                    className={cn(
                      'flex w-full items-center gap-2 px-3 py-2 text-left transition-colors',
                      isActive ? 'bg-s4' : 'hover:bg-s2'
                    )}
                  >
                    <Icon className="h-3.5 w-3.5 shrink-0 text-ink-5" aria-hidden />
                    <span className="min-w-0 flex-1 truncate text-xs text-ink-1">{item.label}</span>
                    {item.hint && <span className="shrink-0 font-mono text-[11px] text-ink-5">{item.hint}</span>}
                  </button>
                )
              })}
            </div>
          ))}

          {searching && <div className="px-3 py-3 text-xs text-ink-5">搜索中…</div>}
          {noResults && (
            <div className="px-3 py-6 text-center text-xs text-ink-5">
              未找到匹配的情报、资产、任务或资产组
            </div>
          )}
          <div className="sticky bottom-0 flex items-center gap-3 border-t border-line-soft bg-s2 px-3 py-1.5 text-[11px] text-ink-6">
            <span>↑↓ 选择</span>
            <span>Enter 跳转</span>
            <span>Esc 关闭</span>
          </div>
        </div>
      )}
    </div>
  )
}

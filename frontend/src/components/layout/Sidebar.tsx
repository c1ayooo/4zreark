import { useEffect } from 'react'
import { Link, useLocation } from 'react-router-dom'
import { ChevronDown, X } from 'lucide-react'
import { cn } from '@/lib/utils'
import { useAuthStore } from '@/store/auth'
import { useAppStore } from '@/store/app'
import { domainForPath, navPathMatches, visibleGroups } from './nav'

// 侧栏（docs/UI-DESIGN.md §3，2026-12-24 修订）：浮动圆角面板——四周留 8px、
// 16px 圆角（rounded-rail）、细描边，不再整高通边；只渲染当前域（页头 Tab）
// 的分组；分组可点开合，当前页所在组自动展开；角色过滤沿用基座（ALL / OPS / ADMIN）。

// 角色标签（底部状态条：在线点 + 用户名 + 角色标签）
const ROLE_LABELS: Record<string, string> = {
  admin: '管理员',
  operator: '操作员',
  user: '用户',
  viewer: '只读',
}

interface SidebarProps {
  mobileOpen?: boolean
  onNavigate?: () => void
}

export default function Sidebar({ mobileOpen = false, onNavigate }: SidebarProps = {}) {
  const location = useLocation()
  const { user } = useAuthStore()
  const role = user?.role ?? 'viewer'
  const expandedGroups = useAppStore((s) => s.expandedGroups)
  const toggleGroup = useAppStore((s) => s.toggleGroup)
  const setGroupExpanded = useAppStore((s) => s.setGroupExpanded)

  // 当前域的分组；域由页头 Tab 决定（§3），跳域即换一组导航
  const domain = domainForPath(location.pathname)
  const domainGroups = visibleGroups(role).filter((group) => group.domain === domain)

  // 子路径优先于父路径高亮，避免两个菜单同时亮；「/」只做全等匹配。
  const activePath = domainGroups
    .flatMap((group) => group.items.map((item) => item.path))
    .filter((path) => navPathMatches(location.pathname, path))
    .sort((a, b) => b.length - a.length)[0]
  const activeGroup = domainGroups.find((group) =>
    group.items.some((item) => item.path === activePath)
  )

  // 当前页所在组默认展开（§3）：进入域内页面时自动撑开，其余组保持用户上次的开合状态。
  const activeGroupId = activeGroup?.id
  useEffect(() => {
    if (activeGroupId) setGroupExpanded(activeGroupId, true)
  }, [activeGroupId, setGroupExpanded])

  return (
    <aside
      className={cn(
        // 浮动面板：left/top/bottom 各 8px（§3）；<1024px 仍是抽屉，沿用汉堡按钮与遮罩
        'fixed left-2 top-2 bottom-2 z-50 flex w-60 flex-col overflow-hidden rounded-rail border border-line bg-rail shadow-lg transition-transform duration-300 lg:z-40 lg:translate-x-0',
        mobileOpen ? 'translate-x-0' : '-translate-x-full'
      )}
    >
      {/* 品牌条：Logo + 4zreark，高 52px，底边 1px line.soft */}
      <div className="flex h-[52px] shrink-0 items-center justify-between border-b border-line-soft px-4">
        <Link to="/" className="flex items-center gap-2">
          <img src="/icon-192x192.png" alt="4zreark" className="h-7 w-7 dark:invert" />
          <span className="text-[15px] font-bold tracking-tight text-ink-1">4zreark</span>
        </Link>
        {/* 移动端抽屉关闭按钮（桌面隐藏） */}
        <button
          type="button"
          className="inline-flex h-8 w-8 items-center justify-center rounded-ctl text-ink-4 hover:bg-s4 hover:text-ink-1 lg:hidden"
          onClick={onNavigate}
          aria-label="关闭导航"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* 当前域分组导航：组标题可点开合（§3），nav 自己滚动 */}
      <nav className="flex-1 space-y-3 overflow-y-auto px-3 py-3">
        {domainGroups.map((group) => {
          const open = expandedGroups.includes(group.id)
          return (
            <div key={group.id}>
              <button
                type="button"
                onClick={() => toggleGroup(group.id)}
                aria-expanded={open}
                className="flex h-7 w-full items-center gap-1 rounded-ctl px-2 text-xs leading-5 text-ink-5 transition-colors hover:text-ink-3"
              >
                <span className="flex-1 text-left">{group.label}</span>
                <ChevronDown
                  className={cn('h-3.5 w-3.5 shrink-0 transition-transform', !open && '-rotate-90')}
                />
              </button>
              {open && (
                <ul>
                  {group.items.map((item) => {
                    const active = activePath === item.path
                    return (
                      <li key={item.path}>
                        <Link
                          to={item.path}
                          onClick={onNavigate}
                          aria-current={active ? 'page' : undefined}
                          className={cn(
                            'flex h-8 items-center gap-2.5 rounded-ctl px-2.5 text-[13px] transition-colors',
                            active
                              ? 'bg-s5 text-ink-1'
                              : 'text-ink-3 hover:bg-s4/60 hover:text-ink-1'
                          )}
                        >
                          <item.icon
                            className={cn(
                              'h-[17px] w-[17px] shrink-0',
                              active ? 'text-ink-1' : 'text-ink-4'
                            )}
                          />
                          <span className="truncate">{item.label}</span>
                        </Link>
                      </li>
                    )
                  })}
                </ul>
              )}
            </div>
          )
        })}
      </nav>

      {/* 底部状态条：在线点 + 用户名 + 角色标签 */}
      <div className="shrink-0 border-t border-line-soft px-4 py-2.5 text-xs">
        <div className="flex items-center gap-2">
          <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-ok" />
          <span className="truncate text-ink-3">{user?.username || '未登录'}</span>
          <span className="ml-auto shrink-0 rounded-chip border border-line bg-s4 px-1.5 py-px text-[11px] leading-4 text-ink-4">
            {ROLE_LABELS[role] ?? role}
          </span>
        </div>
      </div>
    </aside>
  )
}

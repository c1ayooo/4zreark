import { Link, useLocation } from 'react-router-dom'
import { X } from 'lucide-react'
import { cn } from '@/lib/utils'
import { useAuthStore } from '@/store/auth'
import { moduleForPath, visibleModules } from './nav'

// 侧栏（docs/UI-DESIGN.md §3，2026-12-25 三层定案）：浮动圆角面板——四周留 8px、
// 16px 圆角（rounded-rail）、细描边；常驻显示 5 个模块（单层、不折叠、不随域切换），
// 点击模块跳到其落地页；模块下的工作区在页头 Tab（Header），工作区成员页面是
// 页内页签（WorkspaceTabs）。角色过滤沿用基座，空模块整块隐藏。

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

  const modules = visibleModules(role)
  // 当前路径所属模块（最长前缀）；未匹配（登录页、不在导航集合的路由）不高亮任何项
  const activeModuleId = moduleForPath(location.pathname)?.id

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

      {/* 模块导航：5 项单层常驻（§3），nav 自己滚动 */}
      <nav className="flex-1 space-y-0.5 overflow-y-auto px-3 py-3">
        {modules.map((module) => {
          const active = module.id === activeModuleId
          return (
            <Link
              key={module.id}
              to={module.path}
              onClick={onNavigate}
              aria-current={active ? 'page' : undefined}
              className={cn(
                'flex h-8 items-center gap-2.5 rounded-ctl px-2.5 text-[13px] transition-colors',
                active ? 'bg-s5 text-ink-1' : 'text-ink-3 hover:bg-s4/60 hover:text-ink-1'
              )}
            >
              <module.icon
                className={cn(
                  'h-[17px] w-[17px] shrink-0',
                  active ? 'text-ink-1' : 'text-ink-4'
                )}
              />
              <span className="truncate">{module.label}</span>
            </Link>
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

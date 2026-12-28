import { Link, useLocation } from 'react-router-dom'
import { X } from 'lucide-react'
import { cn } from '@/lib/utils'
import { useAuthStore } from '@/store/auth'
import { moduleForPath, visibleModules } from './nav'

// 侧栏（docs/UI-DESIGN.md §3，2026-12-25 三层定案；2026-12-27 图标与栅格重排）：浮动圆角面板——
// 四周留 8px、16px 圆角（rounded-rail）、细描边；常驻显示 5 个模块（单层、不折叠、不随域切换），
// 点击模块跳到其落地页；模块下的工作区在页头 Tab（Header），工作区成员页面是
// 页内页签（WorkspaceTabs）。角色过滤沿用基座，空模块整块隐藏。
//
// 栅格（4px 步进，三条带共用两条基线）：品牌 Logo、模块图标、在线点的左缘同在 16px；
// 品牌名与模块文字的左缘同在 48px（16 + 20 图标 + 12 间距 ＝ 16 + 24 Logo + 8 间距）。
// 模块行高 40px、行距 4px（全站一级导航，不用下拉菜单的 32px 密度）；图标 20px、1.5px 描边（§2.4）。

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
      {/* 品牌条：Logo + 4zreark，高 44px（＋面板上留白 8px ＝ 页头 52px，底边线与页头底边线同高），
          底边 1px line.soft。Logo 作装饰（名称由旁边文字给出） */}
      <div className="flex h-11 shrink-0 items-center justify-between border-b border-line-soft px-4">
        <Link to="/" className="flex items-center gap-2">
          <img src="/icon-192x192.png" alt="" className="h-6 w-6 dark:invert" />
          <span className="text-[15px] font-semibold text-ink-1">4zreark</span>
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
      <nav className="flex-1 space-y-1 overflow-y-auto px-2 pb-4 pt-3" aria-label="模块导航">
        {modules.map((module) => {
          const active = module.id === activeModuleId
          return (
            <Link
              key={module.id}
              to={module.path}
              onClick={onNavigate}
              aria-current={active ? 'page' : undefined}
              className={cn(
                'flex h-10 items-center gap-3 rounded-ctl px-2 text-[13px] transition-colors',
                // 激活＝底 surface.5 ＋ 1px line 发丝描边（内描边，不挤动布局）
                active
                  ? 'bg-s5 text-ink-1 ring-1 ring-inset ring-line'
                  : 'text-ink-3 hover:bg-s4/60 hover:text-ink-1'
              )}
            >
              <module.icon
                strokeWidth={1.5}
                className={cn('h-5 w-5 shrink-0', active ? 'text-ink-1' : 'text-ink-4')}
              />
              <span className={cn('truncate', active && 'font-medium')}>{module.label}</span>
            </Link>
          )
        })}
      </nav>

      {/* 底部状态条：在线点 + 用户名 + 角色标签，高 48px */}
      <div className="flex h-12 shrink-0 items-center border-t border-line-soft px-4 text-xs">
        <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-ok" />
        <span className="ml-2 truncate text-ink-3">{user?.username || '未登录'}</span>
        <span className="ml-auto inline-flex h-5 shrink-0 items-center rounded-chip border border-line bg-s4 px-1.5 text-[11px] text-ink-4">
          {ROLE_LABELS[role] ?? role}
        </span>
      </div>
    </aside>
  )
}

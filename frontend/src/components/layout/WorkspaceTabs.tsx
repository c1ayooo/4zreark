import { useLocation, useNavigate } from 'react-router-dom'
import { cn } from '@/lib/utils'
import { useAuthStore } from '@/store/auth'
import { canonicalNavPath, visibleTabs, workspaceTabsFor } from './nav'

// 工作区页内页签条（docs/UI-DESIGN.md §3，2026-12-25 三层定案）：无 props，
// 自行从当前路由定位「模块 → 工作区」，渲染该工作区成员页面的页签（样式同页头页签）。
// 渲染条件：当前路由精确等于某个成员页签路径（详情页、不在页签集合的路由返回 null），
// 且成员页签过滤角色后 ≥2 个（单页工作区不渲染，避免出现只有一个选项的分段条）。
// 由 MainLayout 固定渲染在页头正下方——同工作区切页时页签条位置恒定，不随页面内容
// 滚动或位移；页面不要再自行放置（页面自带的 ?tab= 分段控件与本条并存、互不替代）。
export default function WorkspaceTabs() {
  const location = useLocation()
  const navigate = useNavigate()
  const { user } = useAuthStore()
  const role = user?.role ?? 'viewer'

  const tabs = visibleTabs(workspaceTabsFor(location.pathname), role)
  // 精确匹配当前路由的页签：详情页（/projects/:id 等）不在页签集合，整条不渲染。
  // 别名路径（/relations→/topology、/verifications→/assets）先折算再匹配——
  // 否则别名页自认了归属（页头/侧栏正常）但页签条整条消失。
  const canonical = canonicalNavPath(location.pathname)
  const activePath = tabs.find((tab) => tab.path === canonical)?.path
  if (tabs.length < 2 || !activePath) return null

  return (
    // 固定条：高 40px、通栏底边线，左右内边距与内容区对齐（px-4 md:px-10 min-[1920px]:px-12）
    <div className="flex h-10 shrink-0 items-center border-b border-line bg-background px-4 md:px-10 min-[1920px]:px-12">
      <nav className="flex items-center gap-1" aria-label="工作区页内页签">
        {tabs.map((tab) => {
          const active = tab.path === activePath
          return (
            <button
              key={tab.path}
              type="button"
              onClick={() => navigate(tab.path)}
              aria-current={active ? 'page' : undefined}
              className={cn(
                'h-7 shrink-0 whitespace-nowrap rounded-ctl px-3 text-[13px] leading-none transition-colors',
                active ? 'bg-s4 text-ink-1' : 'text-ink-4 hover:bg-s4/60 hover:text-ink-2'
              )}
            >
              {tab.label}
            </button>
          )
        })}
      </nav>
    </div>
  )
}

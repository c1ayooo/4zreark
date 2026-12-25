import { Suspense, useEffect, useState } from 'react'
import { Outlet, useLocation } from 'react-router-dom'
import { Skeleton } from 'antd'
import Sidebar from '@/components/layout/Sidebar'
import Header from '@/components/layout/Header'
import WorkspaceTabs from '@/components/layout/WorkspaceTabs'

// 全局框架（docs/UI-DESIGN.md §3，2026-12-24 修订）：左侧栏 240px 浮动面板
// （四周留 8px、圆角，不与屏幕边贴合），内容区左移 256px（240 + 左右各 8px）；
// 顶栏 52px；内容区上 24px、左右 40px（≥1920px 放宽到 48px）。
export default function MainLayout() {
  const [mobileNavOpen, setMobileNavOpen] = useState(false)
  const location = useLocation()

  useEffect(() => {
    setMobileNavOpen(false)
    // 路由切换回到页首：侧栏/页头/工作区页签条都是固定框架，只有内容区换页，
    // 不重置滚动会让新页面停在上一次的滚动偏移上，看起来像闪跳。
    window.scrollTo(0, 0)
  }, [location.pathname])

  return (
    <div className="flex min-h-screen flex-col bg-background">
      <Sidebar mobileOpen={mobileNavOpen} onNavigate={() => setMobileNavOpen(false)} />
      {mobileNavOpen && (
        <button
          type="button"
          aria-label="关闭导航"
          className="fixed inset-0 z-40 bg-foreground/30 lg:hidden"
          onClick={() => setMobileNavOpen(false)}
        />
      )}
      <div className="flex min-w-0 flex-1 flex-col lg:ml-64">
        <Header onMenuClick={() => setMobileNavOpen(true)} />
        {/* 工作区页内页签条：固定在页头正下方（§3），同工作区切页时位置恒定 */}
        <WorkspaceTabs />
        {/* §3 内容区：上 24px、左右 40px；<1280px 收窄到 16/24px，避免表格溢出 */}
        <main className="flex-1 px-4 pb-8 pt-5 md:px-10 md:pt-6 min-[1920px]:px-12">
          {/* Suspense 只包内容区：路由切换时侧栏、顶栏与工作区页签条都不重新挂载。
              不做路由级入场动画——原先 PageTransition(wait 模式) 要先等旧页淡出再挂新页，
              每次点击都有一帧空白，表现为画面闪烁；首访 chunk 仍由 Suspense 骨架兜底。 */}
          <Suspense
            fallback={
              <div className="space-y-4" aria-busy>
                <Skeleton active paragraph={{ rows: 6 }} />
              </div>
            }
          >
            <Outlet />
          </Suspense>
        </main>
        <footer className="border-t border-line-soft px-4 py-3 md:px-10">
          <p className="text-center text-xs text-ink-5">4zreark · c1ayoo</p>
        </footer>
      </div>
    </div>
  )
}

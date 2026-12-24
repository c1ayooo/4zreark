import { Suspense, useEffect, useState } from 'react'
import { Outlet, useLocation } from 'react-router-dom'
import { Skeleton } from 'antd'
import Sidebar from '@/components/layout/Sidebar'
import Header from '@/components/layout/Header'
import { PageTransition } from '@/components/common/PageTransition'

// 全局框架（docs/UI-DESIGN.md §3，2026-12-24 修订）：左侧栏 240px 浮动面板
// （四周留 8px、圆角，不与屏幕边贴合），内容区左移 256px（240 + 左右各 8px）；
// 顶栏 52px；内容区上 24px、左右 40px（≥1920px 放宽到 48px）。
export default function MainLayout() {
  const [mobileNavOpen, setMobileNavOpen] = useState(false)
  const location = useLocation()

  useEffect(() => {
    setMobileNavOpen(false)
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
        {/* §3 内容区：上 24px、左右 40px；<1280px 收窄到 16/24px，避免表格溢出 */}
        <main className="flex-1 px-4 pb-8 pt-5 md:px-10 md:pt-6 min-[1920px]:px-12">
          {/* Suspense 只包内容区：路由切换时侧栏与顶栏不重新挂载，避免整页闪烁。
              PageTransition 按 pathname 做入场动效（fade + 上移）。 */}
          <PageTransition routeKey={location.pathname}>
            <Suspense
              fallback={
                <div className="space-y-4" aria-busy>
                  <Skeleton active paragraph={{ rows: 6 }} />
                </div>
              }
            >
              <Outlet />
            </Suspense>
          </PageTransition>
        </main>
        <footer className="border-t border-line-soft px-4 py-3 md:px-10">
          <p className="text-center text-xs text-ink-5">4zreark · c1ayoo</p>
        </footer>
      </div>
    </div>
  )
}

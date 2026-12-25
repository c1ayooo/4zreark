import { Navigate } from 'react-router-dom'
import { useAuthStore } from '@/store/auth'

// 角色门卫（docs/UI-DESIGN.md §3，2026-12-25 三层导航配套）：按角色档放行路由，
// 角色档（ROLE_ALL / ROLE_OPS / ROLE_ADMIN）统一定义在 components/layout/nav.ts。
// 用法：<Route path="/tasks" element={<RoleRoute roles={ROLE_OPS}><TasksPage /></RoleRoute>} />
// 角色不满足时回首页（replace）——导航里本就看不到无权入口，这里只兜底直敲 URL 的情况。
export default function RoleRoute({
  roles,
  children,
}: {
  roles: string[]
  children: React.ReactNode
}) {
  const { user } = useAuthStore()
  const role = user?.role ?? 'viewer'

  if (!roles.includes(role)) {
    return <Navigate to="/" replace />
  }

  return <>{children}</>
}

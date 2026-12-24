import { create } from 'zustand'
import { persist } from 'zustand/middleware'

interface AppState {
  sidebarCollapsed: boolean
  theme: 'light' | 'dark' | 'system'
  // 侧栏分组展开状态：只存「展开」的组，未出现即收起。
  expandedGroups: string[]
  toggleSidebar: () => void
  setSidebarCollapsed: (collapsed: boolean) => void
  toggleGroup: (id: string) => void
  setGroupExpanded: (id: string, expanded: boolean) => void
  setTheme: (theme: 'light' | 'dark' | 'system') => void
}

// 把主题写到 <html> 上。洞脉暗色是唯一主题（docs/UI-DESIGN.md §1.6）：
// .dark class 恒为真，setTheme/旧持久化的 light/system 不再产生视觉差异
//（保留 API 兼容设置页与旧 localStorage，后续由页面任务清理入口），
// 因此不接收主题参数，无条件恒加 .dark。
export function applyTheme() {
  if (typeof document === 'undefined') return
  document.documentElement.classList.add('dark')
}

export const useAppStore = create<AppState>()(
  persist(
    (set) => ({
      sidebarCollapsed: false,
      theme: 'dark',
      expandedGroups: ['overview'],
      toggleSidebar: () =>
        set((state) => ({ sidebarCollapsed: !state.sidebarCollapsed })),
      setSidebarCollapsed: (collapsed) => set({ sidebarCollapsed: collapsed }),
      toggleGroup: (id) =>
        set((state) => ({
          expandedGroups: state.expandedGroups.includes(id)
            ? state.expandedGroups.filter((g) => g !== id)
            : [...state.expandedGroups, id],
        })),
      setGroupExpanded: (id, expanded) =>
        set((state) => ({
          expandedGroups: expanded
            ? state.expandedGroups.includes(id)
              ? state.expandedGroups
              : [...state.expandedGroups, id]
            : state.expandedGroups.filter((g) => g !== id),
        })),
      setTheme: (theme) => {
        set({ theme })
        applyTheme()
      },
    }),
    {
      name: 'app-storage',
    }
  )
)

// 首屏：localStorage 同步恢复后立刻应用（恒暗，见 applyTheme 注释）。
applyTheme()

// 持久化异步完成时再应用一次；旧持久化的 light/system 值同样只落到 dark。
if (typeof window !== 'undefined') {
  useAppStore.persist?.onFinishHydration(() => applyTheme())
}

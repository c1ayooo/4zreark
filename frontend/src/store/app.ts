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

// 把主题写到 <html> 上（2026-12-29 起支持明/暗切换）：
// .dark class 恒为真——存量 dark: 变体始终按 :root 令牌生效，不写深色变体时不做暗化；
// html[data-theme] 决定明暗令牌（亮色的完整等价令牌见 index.css 的 data-theme=light 块）。
// 默认 dark：不点切换就还是原来的样子；首帧由本文件立即执行 + 持久化完成再应用一次，避免闪烁。
export function applyTheme() {
  if (typeof document === 'undefined') return
  const theme = useAppStore.getState().theme === 'light' ? 'light' : 'dark'
  const root = document.documentElement
  root.classList.add('dark')
  root.dataset.theme = theme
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

// 首屏：localStorage 同步恢复后立刻应用（默认暗色，见 applyTheme 注释）。
applyTheme()

// 持久化异步完成时再应用一次；system 暂按暗色处理，light/dark 保留用户选择。
if (typeof window !== 'undefined') {
  useAppStore.persist?.onFinishHydration(() => applyTheme())
}

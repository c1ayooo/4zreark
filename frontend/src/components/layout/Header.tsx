import { useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Badge, Button, Dropdown, Popover } from 'antd'
import type { MenuProps } from 'antd'
import { useAuthStore } from '@/store/auth'
import { notifyApi, type InAppNotification } from '@/api/notify'
import { cn, formatDate } from '@/lib/utils'
import { Bell, CheckCheck, User, LogOut, Settings, Menu, ChevronRight } from 'lucide-react'
import { SystemUpdateButton } from '@/components/system/SystemUpdateDialog'
import { notificationLink } from '@/lib/notifyLink'
import { headerWorkspacesFor } from './nav'
import CommandPalette from './CommandPalette'
import ThemeMenu from './ThemeMenu'

// 页头工作区页签（docs/UI-DESIGN.md §3，2026-12-25 三层定案）：侧栏选模块，这里显示
// 该模块下的工作区（≥2 个才显示），点击跳工作区落地页；样式同 §5.2 分段控件，
// 激活 Tab 底 surface.4。工作区内的成员页面是页内页签（WorkspaceTabs，MainLayout 固定渲染在页头下方）。
// 总览没有工作区，页头不留页签。全局搜索升级为 ⌘K 命令面板（§10）。

const levelDot: Record<string, string> = {
  critical: 'bg-destructive',
  warning: 'bg-warn-icon',
  info: 'bg-primary',
}

export default function Header({ onMenuClick }: { onMenuClick?: () => void }) {
  const navigate = useNavigate()
  const location = useLocation()
  const { user, logout } = useAuthStore()
  const role = user?.role ?? 'viewer'
  const queryClient = useQueryClient()
  const [notifyOpen, setNotifyOpen] = useState(false)

  const handleLogout = () => {
    logout()
    navigate('/login')
  }

  const unread = useQuery({
    queryKey: ['notify', 'unread'],
    queryFn: notifyApi.unreadCount,
    refetchInterval: 30_000,
    staleTime: 10_000,
  })

  const latest = useQuery({
    queryKey: ['notify', 'latest'],
    queryFn: () => notifyApi.listNotifications({ page: 1, page_size: 8 }),
    enabled: notifyOpen,
    staleTime: 5_000,
  })

  const invalidate = () => queryClient.invalidateQueries({ queryKey: ['notify'] })

  const markAll = useMutation({
    mutationFn: notifyApi.markAllRead,
    onSuccess: invalidate,
  })

  const markOne = useMutation({
    mutationFn: notifyApi.markRead,
    onSuccess: invalidate,
  })

  const unreadCount = unread.data?.data?.count ?? 0
  const items: InAppNotification[] = latest.data?.data?.items ?? []

  const userMenu: MenuProps['items'] = [
    { key: 'label', label: '我的账户', disabled: true },
    { type: 'divider' },
    {
      key: 'account',
      icon: <User className="h-4 w-4" />,
      label: '个人设置',
      onClick: () => navigate('/account'),
    },
    // 系统设置走管理员角色档（RoleRoute），非管理员不给入口
    ...(user?.role === 'admin'
      ? [
          {
            key: 'settings',
            icon: <Settings className="h-4 w-4" />,
            label: '系统设置',
            onClick: () => navigate('/settings'),
          },
        ]
      : []),
    { type: 'divider' },
    {
      key: 'logout',
      icon: <LogOut className="h-4 w-4" />,
      label: '退出登录',
      danger: true,
      onClick: handleLogout,
    },
  ]

  return (
    <header className="flex h-[52px] shrink-0 items-center justify-between gap-4 border-b border-line bg-background px-4 md:px-6">
      <div className="flex min-w-0 flex-1 items-center gap-3 md:gap-5">
        {/* 移动端汉堡：<1024px 侧栏收为抽屉（§3） */}
        <Button
          type="text"
          className="shrink-0 lg:hidden"
          onClick={onMenuClick}
          aria-label="打开导航"
          icon={<Menu className="h-5 w-5" />}
        />

        {/* 页头工作区页签：当前模块下的工作区（≥2 个才显示）；<1024px 隐藏（侧栏收为抽屉，§3），抽屉导航兜底 */}
        <nav className="hidden items-center gap-1 lg:flex" aria-label="工作区导航">
          {(() => {
            const hw = headerWorkspacesFor(location.pathname, role)
            if (!hw || hw.workspaces.length < 2) return null
            // 激活下标由 headerWorkspacesFor 按「工作区落地路径 / 成员页签路径」最长前缀算出
            return hw.workspaces.map((workspace, index) => {
              const active = index === hw.activeIndex
              return (
                <button
                  key={workspace.path}
                  type="button"
                  onClick={() => navigate(workspace.path)}
                  aria-current={active ? 'page' : undefined}
                  className={cn(
                    'h-7 shrink-0 whitespace-nowrap rounded-ctl px-3 text-[13px] leading-none transition-colors',
                    active ? 'bg-s4 text-ink-1' : 'text-ink-4 hover:bg-s4/60 hover:text-ink-2'
                  )}
                >
                  {workspace.label}
                </button>
              )
            })
          })()}
        </nav>

        {/* ⌘K 命令面板：无外框输入 + ⌘K 键帽；防抖 300ms 并行查情报/资产/任务/项目（§10） */}
        <CommandPalette />
      </div>

      <div className="flex items-center gap-2">
        {/* 版本 / 系统更新 */}
        <SystemUpdateButton />

        {/* Notifications（通知中心弹层，未读红点） */}
        <Popover
          open={notifyOpen}
          onOpenChange={setNotifyOpen}
          trigger="click"
          placement="bottomRight"
          arrow={false}
          styles={{ container: { padding: 0, width: 380 } }}
          content={
            <div>
              <div className="flex items-center justify-between px-3 py-2">
                <span className="text-sm font-medium">通知</span>
                {unreadCount > 0 && (
                  <Button
                    type="text"
                    size="small"
                    className="h-7 px-2 text-xs"
                    disabled={markAll.isPending}
                    onClick={() => markAll.mutate()}
                    icon={<CheckCheck className="h-3.5 w-3.5" />}
                  >
                    全部已读
                  </Button>
                )}
              </div>
              <div className="border-t border-line-soft" />
              <div className="max-h-[360px] overflow-y-auto">
                {latest.isLoading ? (
                  <div className="px-3 py-8 text-center text-sm text-ink-4">加载中…</div>
                ) : items.length === 0 ? (
                  <div className="px-3 py-8 text-center text-sm text-ink-4">暂无通知</div>
                ) : (
                  items.map((n) => {
                    const target = notificationLink(n)
                    return (
                      <button
                        key={n.id}
                        type="button"
                        className="flex w-full cursor-pointer flex-col items-start gap-1 border-b border-line-soft px-3 py-2.5 text-left transition-colors last:border-b-0 hover:bg-s2"
                        onClick={() => {
                          if (!n.read) markOne.mutate(n.id)
                          setNotifyOpen(false)
                          if (target) navigate(target)
                        }}
                      >
                        <div className="flex w-full items-center gap-2">
                          <span
                            className={cn(
                              'size-1.5 shrink-0 rounded-full',
                              levelDot[n.level] ?? levelDot.info
                            )}
                          />
                          <span className={cn('min-w-0 truncate text-sm', !n.read && 'font-medium')}>
                            {n.title}
                          </span>
                          <span className="ml-auto shrink-0 text-xs text-ink-5">
                            {formatDate(n.created_at)}
                          </span>
                          {target && <ChevronRight className="size-3.5 shrink-0 text-ink-4" />}
                        </div>
                        {n.content && (
                          <p className="line-clamp-2 w-full whitespace-pre-wrap text-xs text-ink-4">
                            {n.content}
                          </p>
                        )}
                      </button>
                    )
                  })
                )}
              </div>
              <div className="border-t border-line-soft" />
              <button
                type="button"
                className="w-full cursor-pointer py-2.5 text-center text-sm text-primary transition-colors hover:bg-s2"
                onClick={() => {
                  setNotifyOpen(false)
                  // 通知中心并入关注与订阅页（页签 通知中心|关注清单|订阅规则|推送渠道）
                  navigate('/watch?tab=center')
                }}
              >
                查看全部
              </button>
            </div>
          }
        >
          <Badge count={unreadCount} size="small" overflowCount={99}>
            <Button type="text" aria-label="通知" icon={<Bell className="h-5 w-5" />} />
          </Badge>
        </Popover>

        {/* 主题快捷切换（明/暗两键，UI-DESIGN §3：顶栏动作区，通知与账户菜单之间） */}
        <ThemeMenu />

        {/* User Menu */}
        <Dropdown menu={{ items: userMenu }} trigger={['click']} placement="bottomRight">
          <Button type="text" aria-label="账户菜单" className="flex h-9 items-center gap-2 px-2">
            <div className="flex h-7 w-7 items-center justify-center rounded-full bg-s4">
              <User className="h-4 w-4 text-ink-3" />
            </div>
            <span className="hidden md:inline">{user?.nickname || user?.username}</span>
          </Button>
        </Dropdown>
      </div>
    </header>
  )
}

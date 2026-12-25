import { useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { useMutation } from '@tanstack/react-query'
import { Button, Card, Input, Tabs } from 'antd'
import { Lock, Monitor, Moon, Palette, Sun, User } from 'lucide-react'
import { getErrorMessage } from '@/lib/errors'
import { useAuthStore } from '@/store/auth'
import { useAppStore } from '@/store/app'
import { authApi } from '@/api/auth'
import { useToast } from '@/components/ui/use-toast'

// 个人设置（docs/UI-DESIGN.md §6.5）：外观 / 资料 / 密码三个页签。入口在顶栏头像菜单
// （/account），不占侧栏。接口调用方式与系统设置页一致（读 SettingsPage 学习而来，
// 系统设置页保留原有外观/资料/密码页签不动）。
export default function AccountPage() {
  const { toast } = useToast()
  const navigate = useNavigate()
  const { user, logout, updateUser } = useAuthStore()
  const { theme, setTheme } = useAppStore()
  const [searchParams, setSearchParams] = useSearchParams()

  const [profileForm, setProfileForm] = useState({
    nickname: user?.nickname || '',
    email: user?.email || '',
  })
  const [passwordForm, setPasswordForm] = useState({
    oldPassword: '',
    newPassword: '',
    confirmPassword: '',
  })

  // 资料：PUT /auth/profile；成功后同步本地用户态，顶栏昵称即时更新
  const updateProfile = useMutation({
    mutationFn: authApi.updateProfile,
    onSuccess: () => {
      toast({ title: '个人信息更新成功' })
      updateUser({
        nickname: profileForm.nickname,
        email: profileForm.email,
      })
    },
    onError: (e) => {
      toast({ title: getErrorMessage(e, '个人信息更新失败'), variant: 'destructive' })
    },
  })

  const handleSaveProfile = () => {
    if (!profileForm.email && !profileForm.nickname) {
      toast({ title: '请填写至少一项', variant: 'destructive' })
      return
    }
    updateProfile.mutate({
      nickname: profileForm.nickname || undefined,
      email: profileForm.email || undefined,
    })
  }

  // 密码：PUT /auth/password；改密会 bump token_version，当前 token 已失效，
  // 沿用系统设置页的登出逻辑直接回登录页。
  const changePassword = useMutation({
    mutationFn: authApi.changePassword,
    onSuccess: () => {
      toast({ title: '密码修改成功，请使用新密码重新登录' })
      logout()
      navigate('/login')
    },
    onError: (e) => {
      toast({ title: getErrorMessage(e, '密码修改失败'), variant: 'destructive' })
    },
  })

  const handleChangePassword = () => {
    if (!passwordForm.oldPassword || !passwordForm.newPassword) {
      toast({ title: '请填写完整', variant: 'destructive' })
      return
    }
    if (passwordForm.newPassword !== passwordForm.confirmPassword) {
      toast({ title: '两次密码不一致', variant: 'destructive' })
      return
    }
    changePassword.mutate({
      oldPassword: passwordForm.oldPassword,
      newPassword: passwordForm.newPassword,
    })
  }

  return (
    <div className="space-y-4">
      <header>
        <h1 className="text-xl font-semibold text-ink-1">个人设置</h1>
        <p className="mt-1 text-xs text-ink-5">外观偏好与账号资料，仅本人可见</p>
      </header>

      <Tabs
        activeKey={(() => {
          // 深链支持：/account?tab=password（改密横幅与登录页强制改密都跳这里）
          const tab = searchParams.get('tab')
          return tab === 'profile' || tab === 'password' ? tab : 'appearance'
        })()}
        onChange={(key) => setSearchParams(key === 'appearance' ? {} : { tab: key }, { replace: true })}
        className="w-full"
        items={[
          {
            key: 'appearance',
            label: (
              <span className="flex items-center gap-2">
                <Palette className="h-4 w-4" />
                外观
              </span>
            ),
            children: (
              <Card
                title={
                  <div className="flex flex-col gap-1">
                    <span>主题模式</span>
                    <span className="text-xs font-normal leading-relaxed text-ink-5">
                      偏好保存在本机浏览器
                    </span>
                  </div>
                }
              >
                <div className="flex gap-2">
                  <Button
                    type={theme === 'light' ? 'primary' : 'default'}
                    className="flex-1"
                    onClick={() => setTheme('light')}
                  >
                    <Sun className="mr-2 h-4 w-4" />
                    浅色
                  </Button>
                  <Button
                    type={theme === 'dark' ? 'primary' : 'default'}
                    className="flex-1"
                    onClick={() => setTheme('dark')}
                  >
                    <Moon className="mr-2 h-4 w-4" />
                    深色
                  </Button>
                  <Button
                    type={theme === 'system' ? 'primary' : 'default'}
                    className="flex-1"
                    onClick={() => setTheme('system')}
                  >
                    <Monitor className="mr-2 h-4 w-4" />
                    跟随系统
                  </Button>
                </div>
              </Card>
            ),
          },
          {
            key: 'profile',
            label: (
              <span className="flex items-center gap-2">
                <User className="h-4 w-4" />
                资料
              </span>
            ),
            children: (
              <Card
                title={
                  <div className="flex flex-col gap-1">
                    <span>个人资料</span>
                    <span className="text-xs font-normal leading-relaxed text-ink-5">
                      昵称会显示在顶栏账户菜单
                    </span>
                  </div>
                }
              >
                <div className="space-y-4">
                  <div className="space-y-2">
                    <label className="text-sm font-medium">用户名</label>
                    <Input value={user?.username || ''} disabled />
                  </div>
                  <div className="space-y-2">
                    <label className="text-sm font-medium">昵称</label>
                    <Input
                      value={profileForm.nickname}
                      onChange={(e) => setProfileForm({ ...profileForm, nickname: e.target.value })}
                      placeholder="昵称"
                    />
                  </div>
                  <div className="space-y-2">
                    <label className="text-sm font-medium">邮箱</label>
                    <Input
                      type="email"
                      value={profileForm.email}
                      onChange={(e) => setProfileForm({ ...profileForm, email: e.target.value })}
                      placeholder="邮箱"
                    />
                  </div>
                  <Button type="primary" onClick={handleSaveProfile} loading={updateProfile.isPending}>
                    保存修改
                  </Button>
                </div>
              </Card>
            ),
          },
          {
            key: 'password',
            label: (
              <span className="flex items-center gap-2">
                <Lock className="h-4 w-4" />
                密码
              </span>
            ),
            children: (
              <Card
                title={
                  <div className="flex flex-col gap-1">
                    <span>修改密码</span>
                    <span className="text-xs font-normal leading-relaxed text-ink-5">
                      修改成功后需使用新密码重新登录
                    </span>
                  </div>
                }
              >
                <div className="space-y-4">
                  <div className="space-y-2">
                    <label className="text-sm font-medium">当前密码</label>
                    <Input
                      type="password"
                      value={passwordForm.oldPassword}
                      onChange={(e) =>
                        setPasswordForm({ ...passwordForm, oldPassword: e.target.value })
                      }
                      placeholder="当前密码"
                    />
                  </div>
                  <div className="space-y-2">
                    <label className="text-sm font-medium">新密码</label>
                    <Input
                      type="password"
                      value={passwordForm.newPassword}
                      onChange={(e) =>
                        setPasswordForm({ ...passwordForm, newPassword: e.target.value })
                      }
                      placeholder="新密码"
                    />
                  </div>
                  <div className="space-y-2">
                    <label className="text-sm font-medium">确认新密码</label>
                    <Input
                      type="password"
                      value={passwordForm.confirmPassword}
                      onChange={(e) =>
                        setPasswordForm({ ...passwordForm, confirmPassword: e.target.value })
                      }
                      placeholder="确认新密码"
                    />
                  </div>
                  <Button
                    type="primary"
                    onClick={handleChangePassword}
                    loading={changePassword.isPending}
                  >
                    修改密码
                  </Button>
                </div>
              </Card>
            ),
          },
        ]}
      />
    </div>
  )
}

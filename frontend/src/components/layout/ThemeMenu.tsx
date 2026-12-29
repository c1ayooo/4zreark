import { Button, Popover } from 'antd'
import { Moon, Sun } from 'lucide-react'

import { useAppStore } from '@/store/app'

// 页头主题快捷切换（4zreco 规范：顶栏 ThemeMenu，明/暗两键）。
// 默认暗色；点开后选亮/暗即写 app-storage（applyTheme 立即改 html[data-theme]），
// 首帧由 store/app.ts 先读后渲染，避免闪烁。
export default function ThemeMenu() {
  const theme = useAppStore((s) => s.theme)
  const setTheme = useAppStore((s) => s.setTheme)
  const isLight = theme === 'light'

  const content = (
    <div className="flex w-36 flex-col gap-1 p-1" role="menu" aria-label="主题切换">
      {([
        { key: 'light', label: '亮色', icon: <Sun className="h-4 w-4" /> },
        { key: 'dark', label: '暗色', icon: <Moon className="h-4 w-4" /> },
      ] as const).map((item) => (
        <Button
          key={item.key}
          type={theme === item.key ? 'primary' : 'text'}
          size="small"
          className="flex items-center justify-start gap-2"
          icon={item.icon}
          onClick={() => setTheme(item.key)}
        >
          {item.label}
          {theme === item.key && <span className="ml-auto text-xs">当前</span>}
        </Button>
      ))}
    </div>
  )

  return (
    <Popover content={content} trigger="click" placement="bottomRight" arrow={false}>
      <Button
        type="text"
        aria-label={isLight ? '切换为暗色' : '切换为亮色'}
        title={isLight ? '切换为暗色' : '切换为亮色'}
        icon={isLight ? <Moon className="h-5 w-5" /> : <Sun className="h-5 w-5" />}
      />
    </Popover>
  )
}

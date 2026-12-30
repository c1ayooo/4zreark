import { Button, Tooltip } from 'antd'
import { Moon, Sun } from 'lucide-react'

import { useAppStore } from '@/store/app'

// 页头主题切换（2026-12-30 用户拍板：点击即切换，不再弹出亮/暗二选一菜单）。
// 图标与悬浮提示都指向「点击后将变成的模式」：暗色下显示太阳（点它转亮色）、
// 亮色下显示月亮（点它转暗色）。写 app-storage 并由 applyTheme 立即生效。
export default function ThemeMenu() {
  const theme = useAppStore((s) => s.theme)
  const setTheme = useAppStore((s) => s.setTheme)
  const isLight = theme === 'light'

  return (
    <Tooltip title={isLight ? '切换为暗色' : '切换为亮色'}>
      <Button
        type="text"
        aria-label={isLight ? '切换为暗色' : '切换为亮色'}
        title={isLight ? '切换为暗色' : '切换为亮色'}
        icon={isLight ? <Moon className="h-5 w-5" /> : <Sun className="h-5 w-5" />}
        onClick={() => setTheme(isLight ? 'dark' : 'light')}
      />
    </Tooltip>
  )
}

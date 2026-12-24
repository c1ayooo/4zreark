import { useEffect, type ReactNode } from 'react'
import { App as AntdApp, ConfigProvider, theme as antdTheme } from 'antd'
import zhCN from 'antd/locale/zh_CN'
import 'dayjs/locale/zh-cn'
import dayjs from 'dayjs'
import { MotionConfig } from 'framer-motion'
import { _registerToastApi } from '@/components/ui/use-toast'

dayjs.locale('zh-cn')

// 把 antd App 上下文里的 message 实例注册给 toast 兼容层（独立 toast() 用）
function ToastApiBridge() {
  const { message } = AntdApp.useApp()
  useEffect(() => {
    _registerToastApi(message)
  }, [message])
  return null
}

// 洞脉暗色令牌（docs/UI-DESIGN.md §2 / §11）：暗色是唯一主题，恒用 darkAlgorithm。
// antd token 与 Tailwind 令牌同源（tailwind.config.js §2.6 映射），此处为静态 hex。
const themeConfig = {
  algorithm: antdTheme.darkAlgorithm,
  token: {
    colorBgBase: '#0A0A0A',
    colorBgContainer: '#141414',
    colorBgElevated: '#1C1C1C',
    colorBorder: '#2B2C2C',
    colorBorderSecondary: '#272727',
    colorText: '#FAFAFA',
    colorTextSecondary: '#A1A1A1',
    colorTextTertiary: '#7F7F7F',
    colorPrimary: '#155DFC', // 复选框、焦点态（§2.2）
    colorSuccess: '#00D492',
    colorError: '#FF2056',
    colorWarning: '#FE9A00',
    colorInfo: '#00BCFF',
    borderRadius: 8, // §2.4 控件圆角；卡片 12 走 rounded-card
    fontSize: 13, // §2.3 正文 13
    fontFamily:
      "'Noto Sans SC Variable','Inter','PingFang SC','Microsoft YaHei','Noto Sans SC',system-ui,sans-serif",
    // 动效基调：150–250ms、ease-out，与 framer-motion 侧同节奏（§10 reduced-motion 另有降级）
    motionDurationFast: '0.15s',
    motionDurationMid: '0.2s',
    motionDurationSlow: '0.25s',
    motionEaseOut: 'cubic-bezier(0.215, 0.61, 0.355, 1)',
  },
  components: {
    Table: {
      cellPaddingBlockSM: 6,
      cellPaddingInlineSM: 10,
      // §5.7：表头 surface.2、36px 高、12/500 ink.4；行 hover surface.2
      headerBg: '#171717',
      headerSplitColor: '#171717',
      headerColor: '#A1A1A1',
      rowHoverBg: '#171717',
    },
    Menu: {
      // 侧栏/下拉菜单条目：激活块 = surface.5 底 + ink.1 字（§3 侧栏规格）
      itemBorderRadius: 8,
      itemMarginInline: 8,
      itemHeight: 34,
      itemColor: '#D4D4D4',
      itemHoverBg: '#242424',
      itemSelectedBg: '#242424',
      itemSelectedColor: '#FAFAFA',
    },
    Modal: { contentBg: '#141414', headerBg: '#141414' },
    Card: { paddingLG: 16 },
  },
}

export function AntdProvider({ children }: { children: ReactNode }) {
  return (
    <ConfigProvider locale={zhCN} theme={themeConfig}>
      {/* reduced-motion 一刀切：framer-motion 声明式降级；antd 侧由 overrides.css 兜 */}
      <MotionConfig reducedMotion="user">
        <AntdApp>
          <ToastApiBridge />
          {children}
        </AntdApp>
      </MotionConfig>
    </ConfigProvider>
  )
}

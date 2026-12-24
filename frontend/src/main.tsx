import React from 'react'
import ReactDOM from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { BrowserRouter } from 'react-router-dom'
import App from './App'
import { AntdProvider } from './components/common/AntdProvider'
// 副作用导入：store/app 装载时把 .dark class 写到 <html>（暗色是唯一主题，UI-DESIGN §1.6）。
// 新外壳的常驻组件不再引用该 store，必须在入口保证它先于页面执行，
// 否则存量 dark: 变体（如侧栏 logo 反色）不生效。
import './store/app'
// 字体：Latin 与数字用 JetBrains Mono（等宽、tabular），中文用思源黑体 (Noto Sans SC)。
import '@fontsource-variable/jetbrains-mono'
import '@fontsource-variable/noto-sans-sc'
import './index.css'
import './styles/antd-overrides.css'

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      retry: 1,
      staleTime: 5 * 60 * 1000,
    },
  },
})

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <QueryClientProvider client={queryClient}>
      <AntdProvider>
        <BrowserRouter>
          <App />
        </BrowserRouter>
      </AntdProvider>
    </QueryClientProvider>
  </React.StrictMode>,
)

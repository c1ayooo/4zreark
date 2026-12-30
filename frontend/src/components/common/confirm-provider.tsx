import { createContext, useCallback, useContext, useEffect, useRef, type ReactNode } from 'react'

import { App } from 'antd'

export interface ConfirmOptions {
  title: string
  description?: string
  confirmText?: string
  cancelText?: string
  destructive?: boolean
}

type ConfirmFn = (opts: ConfirmOptions | string) => Promise<boolean>

const ConfirmContext = createContext<ConfirmFn | null>(null)

// 主题感知桥：Modal.confirm 静态方法不继承 ConfigProvider 的动态主题（antd
// 已知行为——暗色下确认卡会以亮色底渲染，2026-12-30 浏览器实测抓到），必须经
// AntdApp.useApp() 的 modal 实例发出。Provider 组件本身不在 AntdApp 的 hook
// 作用域内（它先于 children 渲染），由 Bridge 子组件把主题感知的 confirm
// 递回来（与 AntdProvider 的 ToastApiBridge 同一范式）。
function ConfirmBridge({ register }: { register: (fn: ConfirmFn) => void }) {
  const { modal } = App.useApp()
  useEffect(() => {
    register((opts) => {
      const o: ConfirmOptions = typeof opts === 'string' ? { title: opts } : opts
      return new Promise<boolean>((resolve) => {
        modal.confirm({
          title: o.title,
          content: o.description,
          okText: o.confirmText || '确认',
          cancelText: o.cancelText || '取消',
          okButtonProps: o.destructive ? { danger: true } : undefined,
          onOk: () => resolve(true),
          onCancel: () => resolve(false),
        })
      })
    })
  }, [modal, register])
  return null
}

export function ConfirmProvider({ children }: { children: ReactNode }) {
  const fnRef = useRef<ConfirmFn | null>(null)
  const register = useCallback((fn: ConfirmFn) => {
    fnRef.current = fn
  }, [])
  const confirm = useCallback<ConfirmFn>((opts) => {
    const fn = fnRef.current
    if (!fn) {
      // AntdApp 尚未挂载（理论只在挂载前极早期发生）：拒绝执行危险动作，
      // 不静默吞掉——页面会拿到 false 可重试。
      console.warn('[confirm] AntdApp 未就绪，确认被拒绝')
      return Promise.resolve(false)
    }
    return fn(opts)
  }, [])

  return (
    <ConfirmContext.Provider value={confirm}>
      <ConfirmBridge register={register} />
      {children}
    </ConfirmContext.Provider>
  )
}

export function useConfirm(): ConfirmFn {
  const ctx = useContext(ConfirmContext)
  if (!ctx) throw new Error('useConfirm 必须在 ConfirmProvider 内使用')
  return ctx
}

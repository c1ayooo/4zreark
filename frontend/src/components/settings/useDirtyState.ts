import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useToast } from '@/components/ui/use-toast'

// 系统设置·分区脏状态（docs/UI-DESIGN.md §6.19「每区脏状态交互」）：
//   - 每个可编辑区（凭据卡 / 开关卡 / 策略卡）向本 hook 登记待保存改动条数；
//   - 五域入口卡与域内页签按登记值渲染「N」徽标（0 不显示）；
//   - 任一区脏时挂 beforeunload（浏览器原生弹窗，覆盖刷新与关页），统一文案
//     「有未保存的设置改动」。
// 保存 / 重置按钮仍由各区面板持有（代理池面板内置「保存 N 项改动 / 重置」，
// 第三方引擎、模型接入、误报黑名单、存量模块代理各有保存＋重置）；本 hook 只
// 负责计数登记、聚合与离开提示。§6.19 的「站内路由切换统一确认」需要 data
// router 的 useBlocker，本项目是 BrowserRouter，未做（🔶 P5）——站内跳走时草稿
// 会被丢弃且不拦截，只在卸载时 toast 一次性提示，让用户知道有改动没保存。
// 面板随域切换卸载时草稿同样丢弃，登记值同步清零，徽标不留陈旧计数。

/** beforeunload 的统一文案（§6.19；现代浏览器只显示自身文案，returnValue 供旧浏览器与日志）。 */
export const DIRTY_UNLOAD_MESSAGE = '有未保存的设置改动'

/**
 * 面板侧把脏计数上抛给宿主：回调放进 ref，避免宿主内联函数引用变化引发
 * effect 重跑（同 ProxyPoolPanel 的内置写法）。
 * 面板卸载（切到别的域 / 整页离开）即草稿随之销毁，卸载时上报 0 清掉登记。
 */
export function useDirtyReporter(count: number, onDirty?: (count: number) => void): void {
  const cb = useRef(onDirty)
  cb.current = onDirty
  useEffect(() => {
    cb.current?.(count)
  }, [count])
  useEffect(
    () => () => {
      cb.current?.(0)
    },
    [],
  )
}

export interface SettingsDirty {
  /** 各区当前脏计数（含 0）。 */
  counts: Record<string, number>
  /** 登记某区脏计数；与现值相同时不触发重渲染。 */
  setSectionDirty: (section: string, count: number) => void
  /** 脏计数 > 0 的区 key（排序稳定，便于渲染列表）。 */
  dirtySections: string[]
  /** 全部区的改动总数（beforeunload 依据）。 */
  totalDirty: number
  /** 指定区集合的改动总数（五域入口卡的域内聚合徽标）。 */
  sumOf: (sections: readonly string[]) => number
}

export function useSettingsDirty(): SettingsDirty {
  const [counts, setCounts] = useState<Record<string, number>>({})
  const { toast } = useToast()

  const setSectionDirty = useCallback((section: string, count: number) => {
    const next = Math.max(0, count)
    setCounts((prev) => {
      if ((prev[section] ?? 0) === next) return prev
      return { ...prev, [section]: next }
    })
  }, [])

  const totalDirty = useMemo(
    () => Object.values(counts).reduce((sum, n) => sum + n, 0),
    [counts],
  )

  const dirtySections = useMemo(
    () => Object.keys(counts).filter((k) => (counts[k] ?? 0) > 0).sort(),
    [counts],
  )

  const sumOf = useCallback(
    (sections: readonly string[]) => sections.reduce((sum, k) => sum + (counts[k] ?? 0), 0),
    [counts],
  )

  // 任一区脏时注册 beforeunload；离开前浏览器弹原生确认，覆盖刷新与关页。
  useEffect(() => {
    if (totalDirty === 0) return
    const handler = (e: BeforeUnloadEvent) => {
      e.preventDefault()
      e.returnValue = DIRTY_UNLOAD_MESSAGE
      return DIRTY_UNLOAD_MESSAGE
    }
    window.addEventListener('beforeunload', handler)
    return () => window.removeEventListener('beforeunload', handler)
  }, [totalDirty])

  // 站内路由切换不拦截（见文件头）：整页卸载时若有未保存改动，toast 一次性提示
  // 「有 N 项设置改动未保存」。总数取 ref——子面板的清零上报在卸载途中不会触发重渲染，
  // ref 里仍是卸载前的最后登记值。开发态 StrictMode 的模拟卸载发生在首挂载时，
  // 那时还没有任何登记，不会误报。
  const totalRef = useRef(totalDirty)
  totalRef.current = totalDirty
  const toastRef = useRef(toast)
  toastRef.current = toast
  useEffect(
    () => () => {
      const n = totalRef.current
      if (n > 0) {
        toastRef.current({
          title: `有 ${n} 项设置改动未保存`,
          description: '离开设置页已丢弃这些改动。',
        })
      }
    },
    [],
  )

  return { counts, setSectionDirty, dirtySections, totalDirty, sumOf }
}

// 扫描类型分两组执行器（service/task_executor.go 按 task.Type 分派）：
//   - 流水线模块：合成一个任务跑，多模块即 custom，由 applyScanTypes 装配；
//   - 独立执行器类型：各有固定分支，一个任务只能跑其中一种。
//
// 两组混在一个任务里时，独立类型会被流水线静默丢弃。所以每个建任务的入口
// （任务创建表单、策略立即下发）都要先经 splitScanTypes 拆单；这份清单是唯一
// 事实源，别处不要再手抄一份。
export const STANDALONE_TYPES = ['service_detect', 'exposure_scan', 'clue_hunt'] as const

export type StandaloneType = (typeof STANDALONE_TYPES)[number]

/** 独立执行器类型的中文名，用作拆单后任务名的后缀。 */
export const STANDALONE_LABELS: Record<StandaloneType, string> = {
  service_detect: '服务识别',
  exposure_scan: '暴露面探测',
  clue_hunt: '存量线索',
}

export function isStandaloneType(value: string): value is StandaloneType {
  return (STANDALONE_TYPES as readonly string[]).includes(value)
}

/** 把勾选的模块拆成「流水线模块」与「独立执行器类型」，各自保持原顺序、去重。 */
export function splitScanTypes(selected: readonly string[]): {
  pipelineTypes: string[]
  standaloneTypes: StandaloneType[]
} {
  const pipelineTypes: string[] = []
  const standaloneTypes: StandaloneType[] = []
  for (const t of selected) {
    if (isStandaloneType(t)) {
      if (!standaloneTypes.includes(t)) standaloneTypes.push(t)
    } else if (!pipelineTypes.includes(t)) {
      pipelineTypes.push(t)
    }
  }
  return { pipelineTypes, standaloneTypes }
}

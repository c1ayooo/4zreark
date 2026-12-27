// 策略页 API（docs/UI-DESIGN.md §6.6，P1）：策略＝提升为独立页面的「任务模板」
// （task_templates）。这里是 templateApi（frontend/src/api/tasks.ts:372）的薄包装——
// 复用其请求路径与 TS 类型，不另起一套请求、不改 tasks.ts；立即下发复用既有
// POST /tasks/from-template（api/task_handler.go:467）。
import { templateApi, type TaskConfig, type TaskTemplate, type TaskTemplateInput } from '@/api/tasks'

/** 策略实例＝任务模板记录（含 config / updated_at） */
export type Policy = TaskTemplate

/** 新建 / 编辑策略的提交体：name / description / type / is_public / config 复用模板类型 */
export type PolicyInput = TaskTemplateInput

/**
 * 策略配置＝任务 TaskConfig（models/task.go:102）的 JSON 键。模板按原文存储，
 * 下发时 /tasks/from-template 把 config 原样拷进任务（api/task_handler.go:497），
 * 因此这里统一使用后端 snake_case 键；TaskConfig 中的历史 camelCase 兼容键
 * （portRange / pocIds / scanTypes）策略页不写入，只在此补齐模型里已有而
 * TS 类型缺写的键。
 */
export type PolicyConfig = TaskConfig & {
  port_range?: string
  extensions?: string
  use_passive?: boolean
  follow_redirect?: boolean
  engine_query_max_per_engine?: number
  poc_ids?: string[]
  poc_tags?: string[]
  severity_filter?: string[]
}

export const policiesApi = {
  list: templateApi.list,
  create: (data: PolicyInput) => templateApi.create(data),
  update: (id: string, data: PolicyInput) => templateApi.update(id, data),
  remove: templateApi.remove,
  /** 立即下发：用一份策略创建任务（目标为域名 / IP / CIDR 混填，类型前端判定） */
  dispatch: (data: Parameters<typeof templateApi.createTask>[0]) => templateApi.createTask(data),
}

// 只有独立执行器能跑的模块（service/task_executor.go:942-949）：单模块策略直接用该
// 任务类型；其余组合一律走 custom 流水线——只有 custom 分支会按 scan_types 装配模块
// （service/task_executor.go:1411 applyScanTypes），各固定类型分支用的是硬编码配置。
const STANDALONE_TYPES = ['service_detect', 'exposure_scan', 'clue_hunt']

/** 从策略的模块集推导下发任务的 type：单独立模块用自身类型，否则 custom */
export function policyTaskType(config: PolicyConfig): string {
  const modules = config.scan_types ?? config.scanTypes ?? []
  if (modules.length === 1 && STANDALONE_TYPES.includes(modules[0])) return modules[0]
  return 'custom'
}

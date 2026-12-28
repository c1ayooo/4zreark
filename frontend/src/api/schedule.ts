import api from '@/lib/api'
import type { ApiResponse } from '@/lib/api'

// 计划与调度门面（GET /api/schedule，service/schedule_service.go）：三源调度
// 计划的只读聚合视图。启停 / 立即执行等变更不走这里——按 row.source 调既有
// cruiseApi（api/cruise.ts）与 projectApi.plans 系（api/projects.ts）。

export type ScheduleSource = 'cruise' | 'cycle' | 'collection'

// 统一计划行：字段含义与三源映射见后端 service.ScheduleRow 注释。
// id 是「source 内的原始主键」：cruise/collection 为 24 位 hex，cycle 为
// monitoring_plans 自增 ID 的十进制字符串。
export interface ScheduleRow {
  id: string
  source: ScheduleSource
  name: string
  kind: string
  target_desc: string
  schedule_desc: string
  status: string
  next_run: string | null
  last_run: string | null
  last_task_id: string
  project_id: number
}

export interface ScheduleListResponse extends ApiResponse<ScheduleRow[]> {
  total: number
  page: number
  size: number
}

export interface ScheduleListParams {
  type?: ScheduleSource | ''
  status?: string
  page?: number
  pageSize?: number
}

export const scheduleApi = {
  list: async (params: ScheduleListParams): Promise<ScheduleListResponse> => {
    const response = await api.get('/schedule', {
      params: {
        type: params.type || undefined,
        status: params.status || undefined,
        page: params.page,
        page_size: params.pageSize,
      },
    })
    return response as unknown as ScheduleListResponse
  },
}

// 类型胶囊文案（UI-DESIGN §6.7：巡航 info 蓝｜巡检 ok 绿｜采集 warn 琥珀）
export const scheduleSourceLabel: Record<ScheduleSource, string> = {
  cruise: '巡航',
  cycle: '巡检计划',
  collection: '采集计划',
}

// kind 原始值的中文：巡航类型 / 巡检触发方式 / 采集编排模式
export const scheduleKindLabel = (source: ScheduleSource, kind: string): string => {
  const map: Record<ScheduleSource, Record<string, string>> = {
    cruise: { scan: '扫描', digital_assets: '数字资产', enterprise_deep: '企业深度' },
    cycle: { interval: '固定周期', on_change: '资产变化', both: '周期 + 变化' },
    collection: { auto: '自动', full: '全量', staged: '分阶段' },
  }
  return map[source]?.[kind] ?? kind
}

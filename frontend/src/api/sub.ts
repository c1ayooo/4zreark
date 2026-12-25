import api from '@/lib/api'
import type { ApiResponse } from '@/lib/api'

// 订阅规则 / 投递记录 / 额度（P08）的前端契约：docs/contracts/intel-module.md §E.3。
// 规则与投递记录按当前账号隔离（后端取 JWT user_id），前端不传 user_id。

/** 成熟度门槛：any＝不限（含 T0 公告），T2/T3/T4＝最低档位 */
export type SubMinMaturity = 'any' | 'T0' | 'T1' | 'T2' | 'T3' | 'T4'

/** 严重度门槛：any＝不限，其余为最低档位 */
export type SubMinSeverity = 'any' | 'low' | 'medium' | 'high' | 'critical'

/** 产品匹配来源：watch＝关联生效关注产品（推荐）；keywords＝仅按关键词 */
export type SubMatchSource = 'watch' | 'keywords'

export interface SubRule {
  id: number
  name: string
  match_source: SubMatchSource | string
  min_maturity: SubMinMaturity
  min_severity: SubMinSeverity
  keywords: string[]
  /** 目标渠道名列表；空列表 / "all"＝全部启用渠道（契约 §A.11） */
  channels: string[]
  enabled: boolean
  last_delivered_at?: string
  created_at: string
  updated_at: string
}

export interface SubRuleInput {
  name: string
  match_source?: SubMatchSource
  min_maturity?: SubMinMaturity
  min_severity?: SubMinSeverity
  keywords?: string[]
  channels?: string[]
  enabled?: boolean
}

/** 投递状态：skipped_dedup＝去重跳过；skipped_quota＝额度用尽；skipped_off＝渠道未启用 */
export type DeliveryStatus =
  | 'pending'
  | 'sent'
  | 'failed'
  | 'skipped_dedup'
  | 'skipped_quota'
  | 'skipped_off'

export interface DeliveryRecord {
  id: number
  rule_id: number
  rule_name: string
  /** 后端当前返回 intel_id / config_id；vp_id / intel_title / channel_name 尚未回填（watch_handler.ListDeliveries） */
  intel_id: number
  /** 投递使用的渠道配置 id */
  config_id?: number
  vp_id?: string
  intel_title?: string
  channel_name?: string
  status: DeliveryStatus
  error?: string
  created_at: string
  delivered_at?: string
}

/** 投递额度：quota 固定 20（契约 §C.9/§C.10） */
export interface SubQuota {
  delivered: number
  quota: number
}

interface ListPage<T> {
  code: number
  message: string
  data: T[]
  total: number
  page: number
  size: number
}

export const subApi = {
  listRules: (): Promise<ApiResponse<{ rules: SubRule[] }>> => api.get('/sub/rules'),

  createRule: (input: SubRuleInput): Promise<ApiResponse<{ id: number }>> =>
    api.post('/sub/rules', input),

  updateRule: (id: number, input: SubRuleInput): Promise<ApiResponse<null>> =>
    api.put(`/sub/rules/${id}`, input),

  /** 软删（前端 useConfirm） */
  deleteRule: (id: number): Promise<ApiResponse<null>> => api.delete(`/sub/rules/${id}`),

  setEnabled: (id: number, enabled: boolean): Promise<ApiResponse<{ id: number; enabled: boolean }>> =>
    api.put(`/sub/rules/${id}/enabled`, { enabled }),

  listDeliveries: (params?: {
    status?: DeliveryStatus
    page?: number
    page_size?: number
  }): Promise<ListPage<DeliveryRecord>> => api.get('/sub/deliveries', { params }),

  quota: (): Promise<ApiResponse<SubQuota>> => api.get('/sub/quota'),
}

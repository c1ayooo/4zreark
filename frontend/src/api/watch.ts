import api from '@/lib/api'
import type { ApiResponse } from '@/lib/api'
import type { NotifyConfig } from './notify'

// 关注清单与订阅告警（P07/P08）的前端契约：docs/contracts/intel-module.md §E.2。
// 数据边界：关注清单、命中、个人渠道都是当前账号的私有数据（AGENTS §2.7），
// 后端按 JWT user_id 隔离，前端不传 user_id。

/** 生效模式：系统内置 / 仅用我的 / 内置 + 我的 */
export type WatchMode = 'builtin' | 'custom' | 'both'

/** 词条类型：中文 / 英文 / 拼音 / 别名（migration_watch_products.sql 同套枚举） */
export type WatchWordType = 'zh' | 'en' | 'pinyin' | 'alias'

export interface WatchWord {
  word: string
  word_type: WatchWordType | string
}

/** 内置产品分组（含当前账号的启用态与命中计数） */
export interface WatchProductGroup {
  slug: string
  name: string
  category: string
  path_label: string
  core: boolean
  words: WatchWord[]
  enabled: boolean
  hit_count: number
}

/** 我的自定义分组（usr- 前缀 slug） */
export interface UserWatchGroup {
  slug: string
  builtin: boolean
  name: string
  category: string
  path_label: string
  core: boolean
  words: string[]
  enabled: boolean
}

export interface WatchCategoryCount {
  category: string
  count: number
}

/** P07 清单状态卡一次取全（GET /watch/overview） */
export interface WatchOverview {
  mode: WatchMode
  builtin_groups: WatchProductGroup[]
  custom_groups: UserWatchGroup[]
  categories: WatchCategoryCount[]
  stats: {
    /** 内置分组总数（不变） */
    group_total: number
    /** 内置词条总数（平台库规模，不随模式变） */
    word_total: number
    /** 保留字段：内置启用数＋自定义启用数，不随模式变；页面分段计数请用下面两个分项 */
    enabled_groups: number
    /** 内置已启用分组数 */
    builtin_enabled_groups: number
    /** 自定义已启用分组数 */
    custom_enabled_groups: number
    /** 当前生效模式下真正参与匹配的分组数 */
    effective_groups: number
    /** 当前生效模式下真正参与匹配的词条数 */
    effective_words: number
  }
}

export interface WatchCustomGroupInput {
  name: string
  category?: string
  path_label?: string
  words: string[]
  enabled?: boolean
}

/** 匹配现状一次取全（GET /watch/match/status）：供「命中我方」空态与命中页签说明两个来源的规模 */
export interface WatchMatchStatus {
  mode: WatchMode
  /** 当前生效词库分组数 */
  effective_groups: number
  /** 当前生效词条数 */
  effective_words: number
  /** 我的词库级命中条数 */
  word_hits: number
  /** 系统级资产级命中条数 */
  asset_hits: number
  /** 全部项目里带指纹命中的站点数 */
  sites_with_fingerprint: number
  /** 这些站点上识别出的产品（去重指纹规则）数 */
  fingerprint_products: number
  /** 参与资产级关联的情报数（KEV 或成熟度 ≥ T1） */
  notable_intels: number
  /** 当前用户最近一次重算时间 */
  last_run_at: string | null
  /** 手动重算节流窗口秒数（服务层 60s 默认，intel.match.throttle_seconds 可调） */
  throttle_seconds: number
}

/** 命中记录：词库命中（word）与真实资产命中（asset）统一，行内带情报实体反查字段。
 *  vp_id 为空串＝旧行未归并到统一实体，此时只能显示「情报 #id」占位、不给详情链接。 */
export interface WatchHit {
  id: number
  intel_id: number
  /** 情报实体编号（VP-YYYY-NNNNNN）；可能为空串（旧行未归并） */
  vp_id: string
  title: string
  cve: string
  /** critical/high/medium/low/unknown/''，展示用中文：严重/高危/中危/低危/待评 */
  severity: string
  /** T0..T4，可能为空 */
  maturity: string
  urgency: number
  match_type: 'word' | 'asset'
  slug: string
  word: string
  site_id?: number
  /** 资产命中才有：站点 host */
  host?: string
  project_id?: number
  /** 资产命中才有 */
  project_name?: string
  evidence: string
  matched_at: string
}

/** 渠道行（GET /watch/channels）：个人 + 系统级视角，密钥与投递目标不回显。 */
export interface WatchChannelRow {
  name: string
  type: NotifyConfig['type'] | string
  enabled: boolean
  min_level: string
  scope: 'system' | 'personal'
  user_id?: string
  has_config?: boolean
}

/** 命中重算结果（POST /watch/match/run）：立即排队、异步重算，服务层 60s 节流。
 *  queued=true＝已排队；节流窗口内返回 queued=false、throttled=true（不是错误）。 */
export interface WatchMatchRunResult {
  queued: boolean
  throttled: boolean
  /** 节流剩余秒数（throttled=true 时有值） */
  retry_after: number
}

interface ListPage<T> {
  code: number
  message: string
  data: T[]
  total: number
  page: number
  size: number
}

export const watchApi = {
  /** P07 清单状态卡 + 分组网格一次取全 */
  overview: (): Promise<ApiResponse<WatchOverview>> => api.get('/watch/overview'),

  /** 内置产品库（分类/分组/词条，?category=&q=&page=） */
  listProducts: (params?: {
    category?: string
    q?: string
    page?: number
    page_size?: number
  }): Promise<ListPage<WatchProductGroup>> => api.get('/watch/products', { params }),

  /** 内置分组启停 */
  setGroupEnabled: (slug: string, enabled: boolean): Promise<ApiResponse<{ slug: string; enabled: boolean }>> =>
    api.put(`/watch/groups/${encodeURIComponent(slug)}/enabled`, { enabled }),

  /** 新增自定义分组 */
  createCustom: (input: WatchCustomGroupInput): Promise<ApiResponse<{ slug: string }>> =>
    api.post('/watch/custom', input),

  /** 更新自定义分组 */
  updateCustom: (slug: string, input: WatchCustomGroupInput): Promise<ApiResponse<{ slug: string }>> =>
    api.put(`/watch/custom/${encodeURIComponent(slug)}`, input),

  /** 删除自定义分组（前端 useConfirm） */
  deleteCustom: (slug: string): Promise<ApiResponse<null>> =>
    api.delete(`/watch/custom/${encodeURIComponent(slug)}`),

  /** 复制内置分组为自定义 */
  copyBuiltin: (slug: string): Promise<ApiResponse<{ slug: string }>> =>
    api.post(`/watch/custom/${encodeURIComponent(slug)}/copy`),

  /** 生效模式 */
  getSettings: (): Promise<ApiResponse<{ mode: WatchMode }>> => api.get('/watch/settings'),

  updateSettings: (mode: WatchMode): Promise<ApiResponse<{ mode: WatchMode }>> =>
    api.put('/watch/settings', { mode }),

  /** 匹配现状（生效词库规模 / 两类命中计数 / 带指纹站点与产品数） */
  matchStatus: (): Promise<ApiResponse<WatchMatchStatus>> => api.get('/watch/match/status'),

  /** 手动重算命中：立即排队、异步重算（服务端 60s 节流，节流内返回 throttled 而非报错） */
  runMatch: (): Promise<ApiResponse<WatchMatchRunResult>> => api.post('/watch/match/run'),

  /** 命中列表（?match_type=word|asset&page=） */
  listHits: (params?: {
    match_type?: 'word' | 'asset'
    slug?: string
    page?: number
    page_size?: number
  }): Promise<ListPage<WatchHit>> => api.get('/watch/hits', { params }),

  // ---- 个人推送渠道（契约 §D.6 scope 语义；登录即可） ----

  /** 渠道列表（scope=personal|system|both，缺省 both；密钥不回显） */
  listChannels: (scope?: 'personal' | 'system' | 'both'): Promise<ApiResponse<{ configs: WatchChannelRow[] }>> =>
    api.get('/watch/channels', { params: { scope } }),

  /** 新增个人渠道（body 同 NotifyConfig；归属取 JWT） */
  createChannel: (config: NotifyConfig): Promise<ApiResponse<{ name: string; type: string }>> =>
    api.post('/watch/channels', config),

  /** 更新个人渠道（(name,type) 幂等覆盖；掩码密钥由后端合并保留） */
  updateChannel: (config: NotifyConfig): Promise<ApiResponse<{ name: string; type: string }>> =>
    api.put('/watch/channels', config),

  /** 删除个人渠道（前端 useConfirm） */
  deleteChannel: (name: string, type: string): Promise<ApiResponse<null>> =>
    api.delete('/watch/channels', { params: { name, type } }),

  /** 个人渠道启停 */
  enableChannel: (name: string, type: string, enabled: boolean): Promise<ApiResponse<null>> =>
    api.post('/watch/channels/enable', { name, type, enabled }),

  /** 测试发送个人渠道（掩码密钥由后端按已存值合并） */
  testChannel: (config: NotifyConfig): Promise<ApiResponse<null>> =>
    api.post('/watch/channels/test', config),
}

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
    group_total: number
    word_total: number
    enabled_groups: number
  }
}

export interface WatchCustomGroupInput {
  name: string
  category?: string
  path_label?: string
  words: string[]
  enabled?: boolean
}

/** 命中记录：词库命中（word）与真实资产命中（asset）统一。
 *  title/vp_id/host 后端尚未反查回填（watch_handler.ListHits），按可选渲染。 */
export interface WatchHit {
  id: number
  intel_id: number
  vp_id?: string
  title?: string
  severity?: string
  match_type: 'word' | 'asset'
  slug: string
  word: string
  site_id?: number
  host?: string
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

/** 命中重算结果（服务层 60s 节流） */
export interface WatchMatchRunResult {
  word?: number
  asset?: number
  total?: number
  throttled?: boolean
  [key: string]: unknown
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

  /** 手动重算命中（服务端 60s 节流） */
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

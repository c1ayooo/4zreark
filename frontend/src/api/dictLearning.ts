import api, { ApiResponse } from '@/lib/api'

// 字典自学习：子域首标签 / 接口路径按任务出现频次自动晋升进词表。

export type DictLearningKind = 'subdomain' | 'path'

export interface DictLearningEntry {
  id: number
  kind: DictLearningKind
  value: string
  /** 观察到该词的任务数（每任务每值 +1） */
  hits: number
  denied: boolean
  promoted_at?: string | null
  first_seen: string
  last_seen: string
  last_project_id: number
}

export interface DictLearningConfig {
  enabled: boolean
  subdomain_min_hits: number
  path_min_hits: number
}

export interface DictLearningPage {
  items: DictLearningEntry[]
  total: number
  page: number
  page_size: number
}

export const dictLearningApi = {
  list: (params: { kind?: string; page?: number; page_size?: number }) =>
    api.get<unknown, { code: number; data: DictLearningPage }>('/dict-learning', { params }),
  config: () => api.get<unknown, ApiResponse<DictLearningConfig>>('/dict-learning/config'),
  saveConfig: (cfg: DictLearningConfig) =>
    api.put<unknown, ApiResponse<null>>('/dict-learning/config', cfg),
  setDenied: (id: number, denied: boolean) =>
    api.post<unknown, ApiResponse<null>>(`/dict-learning/${id}/deny`, { denied }),
  stats: () =>
    api.get<unknown, ApiResponse<Record<string, number>>>('/dict-learning/stats'),
}

// ---------------------------------------------------------------------------
// 路径发布候选（学得路径 → 语义分类 + 置信度 → 人工审批 → 推模板仓 dicts/dirscan/）
// ---------------------------------------------------------------------------

export type DictPathCandidateStatus = 'pending' | 'approved' | 'rejected' | 'published'

export interface DictPathSampleHost {
  host?: string
  project_id?: number
  [key: string]: unknown
}

export interface DictPathCandidate {
  id: number
  value: string
  /** admin / api / actuator / config / backup / upload / dev / misc */
  category: string
  /** dict_learning 任务命中数 */
  hits: number
  /** site_routes 独立站点数 */
  host_count: number
  /** 置信度 0-100 */
  score: number
  status: DictPathCandidateStatus
  sample_hosts: DictPathSampleHost[]
  decided_at?: string | null
  publish_log_id: number
  updated_at: string
}

// 后端 ListCandidates 走 SuccessWithPagination（§4.3 响应包约定）：
// data 是行数组，total/page/size 与 data 平级，不是嵌套对象。
export interface DictPathCandidatePage {
  code: number
  message: string
  data: DictPathCandidate[]
  total: number
  page: number
  size: number
}

export interface DictPublishLogEntry {
  id: number
  category: string
  path: string
  entry_count: number
  status: 'published' | 'skipped' | 'failed'
  commit?: string
  error?: string
  created_at: string
}

export const dictPublishApi = {
  listCandidates: (params: { status?: string; category?: string; page?: number; page_size?: number }) =>
    api.get<unknown, DictPathCandidatePage>('/dict-learning/publish/candidates', { params }),
  generate: () =>
    api.post<unknown, ApiResponse<{ promoted: number; upserted: number }>>('/dict-learning/publish/generate'),
  approve: (ids: number[]) =>
    api.post<unknown, ApiResponse<{ updated: number }>>('/dict-learning/publish/candidates/approve', { ids }),
  reject: (ids: number[]) =>
    api.post<unknown, ApiResponse<{ updated: number }>>('/dict-learning/publish/candidates/reject', { ids }),
  enqueue: (category = '') =>
    api.post<unknown, ApiResponse<null>>('/dict-learning/publish/enqueue', { category }),
  logs: (limit = 100) =>
    api.get<unknown, ApiResponse<{ items: DictPublishLogEntry[] }>>('/dict-learning/publish/log', { params: { limit } }),
  counts: () =>
    api.get<unknown, ApiResponse<{ counts: Record<string, number> }>>('/dict-learning/publish/stats'),
}

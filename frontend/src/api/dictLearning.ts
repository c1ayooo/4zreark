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

/** 词表类型：path（目录路径，dicts/dirscan/）与 subdomain（子域首标签，dicts/subdomain/） */
export type DictWordKind = 'path' | 'subdomain'

export interface DictPathCandidate {
  id: number
  /** path | subdomain（后端缺省回 path） */
  kind?: DictWordKind
  value: string
  /** 路径：admin/api/actuator/config/backup/upload/dev/misc；子域：env/api/admin/app/ops/data/misc */
  category: string
  /** dict_learning 任务命中数 */
  hits: number
  /** 路径=site_routes 独立站点数；子域=dict_learning_roots 独立根域数 */
  host_count: number
  /** 置信度 0-100 */
  score: number
  status: DictPathCandidateStatus
  /** 发布建议三档：publish/review/discard（空=未生成）；机器算档、人工拍板 */
  advice?: string
  advice_reason?: string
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

/** 子域标签语义分类文案（后端 DictSubdomainCategory 的七类） */
export const dictSubdomainCategoryLabels: Record<string, string> = {
  env: '环境',
  api: 'API',
  admin: '管理面',
  app: '应用',
  ops: '运维工具',
  data: '数据组件',
  misc: '未分类',
}

export const dictPublishApi = {
  listCandidates: (params: { kind?: DictWordKind; status?: string; category?: string; page?: number; page_size?: number }) =>
    api.get<unknown, DictPathCandidatePage>('/dict-learning/publish/candidates', { params }),
  generate: (kind: DictWordKind = 'path') =>
    api.post<unknown, ApiResponse<{ promoted: number; upserted: number }>>('/dict-learning/publish/generate', { kind }),
  approve: (ids: number[]) =>
    api.post<unknown, ApiResponse<{ updated: number }>>('/dict-learning/publish/candidates/approve', { ids }),
  reject: (ids: number[]) =>
    api.post<unknown, ApiResponse<{ updated: number }>>('/dict-learning/publish/candidates/reject', { ids }),
  enqueue: (kind: DictWordKind = 'path', category = '') =>
    api.post<unknown, ApiResponse<null>>('/dict-learning/publish/enqueue', { kind, category }),
  /** 按建议一键处理：批准全部「发布」档 pending、驳回全部「放弃」档 pending */
  applyAdvice: (kind: DictWordKind = 'path') =>
    api.post<unknown, ApiResponse<{ approved: number; rejected: number }>>('/dict-learning/publish/apply-advice', { kind }),
  logs: (limit = 100) =>
    api.get<unknown, ApiResponse<{ items: DictPublishLogEntry[] }>>('/dict-learning/publish/log', { params: { limit } }),
  counts: (kind: DictWordKind = 'path') =>
    api.get<unknown, ApiResponse<{ counts: Record<string, number> }>>('/dict-learning/publish/stats', { params: { kind } }),
}

import api, { ApiResponse } from '@/lib/api'

export type CollectionStageStatus = 'pending' | 'running' | 'completed' | 'failed' | 'skipped'

export interface CollectionPlan {
  id: string
  project_id: number
  mode: 'auto' | 'full' | 'staged' | string
  status: 'pending' | 'running' | 'completed' | 'failed' | 'cancelled' | string
  current_stage: string
  deadline?: string
  created_at: string
  updated_at: string
}

export interface CollectionStage {
  id: number
  plan_id: string
  stage: string
  task_id?: string
  status: CollectionStageStatus | string
  attempt: number
  skip_reason?: string
  started_at?: string
  finished_at?: string
  task_name?: string
  task_status?: string
  task_progress?: number
}

export interface CollectionPlanDetail {
  plan: CollectionPlan
  stages: CollectionStage[]
}

export interface CollectionPlanListResponse {
  code: number
  message: string
  data: CollectionPlan[]
  total: number
  page: number
  size: number
}

export const collectionApi = {
  listPlans: async (params?: {
    projectId?: number
    status?: string
    page?: number
    pageSize?: number
  }): Promise<CollectionPlanListResponse> => {
    const response = await api.get('/collection/plans', {
      params: {
        project_id: params?.projectId,
        status: params?.status,
        page: params?.page,
        page_size: params?.pageSize,
      },
    })
    return response as unknown as CollectionPlanListResponse
  },

  getPlan: async (id: string): Promise<ApiResponse<CollectionPlanDetail>> => {
    const response = await api.get(`/collection/plans/${id}`)
    return response as unknown as ApiResponse<CollectionPlanDetail>
  },

  /** 采集目标合并表（UI-DESIGN §6.24，契约 docs/contracts/collection-targets.md §3.1）：
      只读聚合，服务端按调用方可读的源过滤——user/viewer 只会拿到发现候选行，不报错。 */
  listTargets: (params: CollectionTargetParams = {}) =>
    api.get<unknown, CollectionTargetListResponse>('/collection/targets', {
      params: {
        project_id: params.projectId || undefined,
        type: params.type || undefined,
        status: params.status || undefined,
        q: params.q || undefined,
        page: params.page,
        page_size: params.pageSize,
      },
    }),
}

/** 合并表的一行来自哪张源表；行键用 `src:id` 复合（三类主键类型不同，裸 id 会撞车） */
export type CollectionTargetSrc = 'seed' | 'enterprise' | 'discovery'

export interface CollectionTarget {
  src: CollectionTargetSrc
  /** 源表主键；三类统一成字符串 */
  id: string
  project_id: number
  /** 种子七类 kind；企业候选恒为 domain；发现候选按 asset_candidates.kind */
  kind: string
  value: string
  /** 发现候选：crtsh / engine；其余为空串 */
  source: string
  /** 企业候选的归属企业；其余为空串 */
  entity_name: string
  /** 发现候选 0–100；其余为 0 */
  confidence: number
  /** 种子 enabled / disabled；企业候选 candidate / imported / rejected；发现候选 pending / accepted / rejected */
  status: string
  created_at: string
  /** 发现候选的决策时间；其余为 null */
  decided_at: string | null
  /** 种子的能力配置（与 GET /seeds 同一份）；候选行与无配置的种子为 null */
  capability: Record<string, unknown> | null
  /** 企业候选的证据（站点 ＋ 备案号，与 /enterprise-entities/candidates 的 evidence 同算式）；其余为空串 */
  evidence: string
}

export interface CollectionTargetParams {
  /** 0 / 缺省＝全部资产组 */
  projectId?: number
  type?: CollectionTargetSrc | ''
  status?: string
  q?: string
  page?: number
  pageSize?: number
}

export interface CollectionTargetListResponse {
  code: number
  message: string
  data: CollectionTarget[]
  total: number
  page: number
  size: number
}

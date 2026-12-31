import api from '@/lib/api'
import type { ApiResponse } from '@/lib/api'

// G5：变更事件时间线（/api/events）与关系图谱（/api/relations）。

export type AssetEventType = 'first_seen' | 'attribute_change' | 'reappear' | 'archived'

export interface AssetEvent {
  id: number
  project_id: number
  site_id: number
  record_id: number | null
  event_type: AssetEventType | string
  title: string
  before: Record<string, unknown>
  after: Record<string, unknown>
  created_at: string
  /** /api/changes 附带：站点值与项目名 */
  asset_value?: string
  project_name?: string
}

export const relationTypeLabel: Record<string, string> = {
  domain_parent: '父子域',
  same_ip: '同 IP',
  same_cert: '同证书',
  same_icon: '同图标',
  same_fp: '同技术栈',
  same_c_segment: '同 C 段',
  redirect: '跳转关系',
  cname: 'CNAME',
  api_ref: 'API 引用',
  same_cert_org: '同证书组织',
  env_sibling: '环境兄弟域',
  same_body: '同响应体',
  same_cookie: '同 Cookie 集',
  same_js: '同 JS 框架',
  same_icp_owner: '同 ICP 主体',
  same_person: '同 ICP 负责人',
}

// 边类型配色：明暗两套主题都可读的中饱和度色；图例/画布/抽屉共用。
export const relationTypeColor: Record<string, string> = {
  domain_parent: '#10b981',
  same_ip: '#f97316',
  same_cert: '#ef4444',
  same_icon: '#8b5cf6',
  same_fp: '#0ea5e9',
  same_c_segment: '#eab308',
  redirect: '#ec4899',
  cname: '#64748b',
  api_ref: '#14b8a6',
  same_cert_org: '#f43f5e',
  env_sibling: '#a855f7',
  same_body: '#84cc16',
  same_cookie: '#f59e0b',
  same_js: '#38bdf8',
  same_icp_owner: '#0d9488',
  same_person: '#d946ef',
}

export const eventTypeLabel: Record<string, string> = {
  first_seen: '首次发现',
  attribute_change: '属性变化',
  reappear: '重新出现',
  content_change: '内容变化',
  takeover: '接管风险',
  archived: '已归档',
  fingerprint_change: '指纹变化',
}

export const eventTypeVariant = (
  type: string
): 'default' | 'secondary' | 'destructive' | 'outline' => {
  if (type === 'first_seen') return 'default'
  if (type === 'reappear') return 'default'
  if (type === 'takeover') return 'destructive'
  if (type === 'archived') return 'outline'
  return 'secondary'
}

export const assetEventApi = {
  list: (limit = 50) =>
    api.get<unknown, ApiResponse<{ items: AssetEvent[]; limit: number }>>('/events', {
      params: { limit },
    }),
  /**
   * 变更时间线（/api/changes）：服务端按项目/事件类型过滤，
   * 行内额外带 asset_value / project_name。
   */
  changes: (
    params: { project_id?: number; event_type?: string; limit?: number } = {}
  ) =>
    api.get<unknown, ApiResponse<{ items: AssetEvent[]; total: number; limit: number }>>(
      '/changes',
      {
        params: {
          project_id: params.project_id || undefined,
          event_type: params.event_type || undefined,
          limit: params.limit || undefined,
        },
      }
    ),
}

export interface RelationNode {
  id: number
  project_id: number
  host: string
  value: string
  title: string
  ip: string
  /** favicon sha256；旧后端可能不带，渲染时回退字母头像 */
  icon_sha256?: string
}

export interface RelationEdge {
  id: number
  type: string
  key: string
  confidence: number
  left: RelationNode
  right: RelationNode
}

/** 单条边的证据行（GET /relations/evidence），side 标明记录属于边的哪一侧 */
export interface RelationEvidenceItem {
  record_id: number
  source: string
  value: string
  note: string
  observed_at?: string
  side: 'left' | 'right' | string
  host: string
}

export interface RelationGraphData {
  nodes: RelationNode[]
  edges: RelationEdge[]
  total_edges: number
  truncated: boolean
}

export interface RelationIndexStatus {
  by_type: Record<string, number>
  edges: number
  evidence: number
  sites: number
}

/** 攻击路径上的一跳（关系边） */
export interface AttackPathStep {
  relation_id: number
  type: string
  key: string
  confidence: number
  from: RelationNode
  to: RelationNode
}

/** 攻击路径建议：边缘入口 → 核心资产的启发式优先级推荐 */
export interface AttackPath {
  id: string
  from: RelationNode
  to: RelationNode
  steps: AttackPathStep[]
  score: number
  priority: 'high' | 'medium' | 'low' | string
  reasons: string[]
}

export interface AttackPathResult {
  items: AttackPath[]
  total: number
}

export const relationApi = {
  /** 图谱。type 可选：domain_parent / same_ip / same_cert / same_icon / same_fp / same_c_segment / redirect 之一 */
  list: (params: { project_id?: number; type?: string; limit?: number } = {}) =>
    api.get<unknown, ApiResponse<RelationGraphData>>('/relations', { params }),

  indexStatus: (projectId?: number) =>
    api.get<unknown, ApiResponse<RelationIndexStatus>>('/relations/index-status', {
      params: { project_id: projectId || undefined },
    }),

  rebuild: (projectId?: number) =>
    api.post<unknown, ApiResponse<{ by_type: Record<string, number> }>>(
      '/governance/relations/rebuild',
      {},
      { params: { project_id: projectId || undefined } }
    ),

  /** 单条关系边的证据行（图谱点边时懒加载） */
  edgeEvidence: (relationId: number) =>
    api.get<unknown, ApiResponse<{ evidence: RelationEvidenceItem[] }>>('/relations/evidence', {
      params: { relation_id: relationId },
    }),

  /** 攻击路径推荐（边缘入口 → 核心资产，启发式建议） */
  attackPaths: (params: { project_id?: number; limit?: number } = {}) =>
    api.get<unknown, ApiResponse<AttackPathResult>>('/relations/attack-paths', {
      params: {
        project_id: params.project_id || undefined,
        limit: params.limit || undefined,
      },
    }),
}

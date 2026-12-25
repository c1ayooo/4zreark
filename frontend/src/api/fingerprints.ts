import api from '@/lib/api'

// v4 §17：指纹库页面用的治理域规则接口（覆盖 expression 与条件树两种规则）。

export interface FpRule {
  id: string
  name: string
  category: string
  version: string
  enabled: boolean
  dsl_version: number
  condition_tree?: Record<string, unknown> | null
  rules?: Array<{ type: string; key?: string; pattern: string; operator: string }>
  expression?: string
  source: string
  created_at: string
  updated_at: string
}

export interface FpListResponse {
  code: number
  message: string
  data: FpRule[]
  total: number
  page: number
  size: number
}

export interface FpRuleInput {
  name: string
  category: string
  version?: string
  enabled: boolean
  expression?: string
  condition_tree?: Record<string, unknown> | null
  source?: string
}

export const fpApi = {
  list: (params: {
    q?: string
    category?: string
    source?: string
    enabled?: string
    page?: number
    page_size?: number
  }) => api.get<unknown, FpListResponse>('/governance/fingerprints', { params }),

  upsert: (body: FpRuleInput) =>
    api.post<unknown, { code: number; message: string; data: FpRule }>(
      '/governance/fingerprints',
      body
    ),

  remove: (name: string) =>
    api.delete<unknown, { code: number; message: string }>(
      `/governance/fingerprints/${encodeURIComponent(name)}`
    ),

  toggle: (name: string, enabled: boolean) =>
    api.post<unknown, { code: number; message: string }>(
      `/governance/fingerprints/${encodeURIComponent(name)}/toggle`,
      { enabled }
    ),

  sync: () =>
    api.post<unknown, { code: number; message: string; data: { sources: unknown } }>(
      '/governance/fingerprints/sync'
    ),

  sources: () =>
    api.get<unknown, { code: number; message: string; data: { sources: unknown; counts: Record<string, number> } }>(
      '/governance/fingerprints/sources'
    ),
}

// ---- 指纹候选（被动学习最小闭环）----
// sites.icon_mmh3 聚出的未覆盖图标簇 → 待审 → 确认后生成 source='learned' 规则。

export interface FpCandidateSite {
  id: number
  host: string
  title: string
}

export interface FpCandidate {
  id: number
  kind: string
  feature_key: string
  suggested_name: string
  dsl_expr: string
  site_count: number
  hit_site_count: number
  sample_sites: FpCandidateSite[]
  status: 'pending' | 'confirmed' | 'rejected'
  rule_id?: string
  reviewed_at?: string | null
  created_at: string
  updated_at: string
}

export interface FpCandidateListResponse {
  code: number
  message: string
  data: FpCandidate[]
  total: number
  page: number
  size: number
}

export const fpCandidateApi = {
  list: (params: { status?: string; page?: number; page_size?: number }) =>
    api.get<unknown, FpCandidateListResponse>('/governance/fingerprint-candidates', { params }),

  run: () =>
    api.post<unknown, { code: number; message: string; data: { created: number; scanned: number } }>(
      '/governance/fingerprint-candidates/run'
    ),

  confirm: (id: number, name?: string) =>
    api.post<unknown, { code: number; message: string; data: { candidate: FpCandidate } }>(
      `/governance/fingerprint-candidates/${id}/confirm`,
      { name: name || undefined }
    ),

  reject: (id: number) =>
    api.post<unknown, { code: number; message: string }>(
      `/governance/fingerprint-candidates/${id}/reject`
    ),
}

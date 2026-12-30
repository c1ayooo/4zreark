import api from '@/lib/api'
import type { ApiResponse } from '@/lib/api'

// 后端 /api/vuln-intel 的响应形状：
//   列表走 SuccessWithPagination：{ code, message, data: [...], total, page, size }
//   统计/详情/富化走 Success：{ code, message, data: {...} }

/** 统一严重度枚举（§4.6；'info' 从旧联合类型移除，入库映射层统一转换） */
export type IntelSeverity = 'critical' | 'high' | 'medium' | 'low' | 'unknown'
/** 成熟度 T0–T4（AGENTS §4.6 口径） */
export type IntelMaturity = 'T0' | 'T1' | 'T2' | 'T3' | 'T4'
export type VerifyForm = 'remote_http' | 'remote_net' | 'local' | 'logic' | 'unknown'

export interface IntelPOC {
  full_name: string
  url: string
  stars: number
  verdict: string
  triage_score: number
}

export interface IntelItem {
  unique_key: string
  title: string
  description: string
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
  cve: string
  disclosure: string
  solutions: string
  source: string
  source_name: string
  source_url: string
  tags: string[]
  references: string[]
  created_at: string
  updated_at: string
  lab_only: boolean
  enriched_at?: string
  has_poc?: boolean
  cvss_score?: number
  cvss_vector?: string
  cwes?: number[]
  affected?: string[]
  github_poc?: IntelPOC[]
  maturity?: string
  urgency?: number
  kev?: boolean
  vp_id?: string
  epss?: number
  epss_percentile?: number
  poison_risk?: number
  summary_zh?: string
  verify_form?: string
  first_seen_at?: string
  ai_quality_score?: number
}

export interface IntelStats {
  total: number
  by_source: { source_name: string; count: number }[]
  by_severity: { severity: string; count: number }[]
}

export interface EnrichmentStatus {
  total: number
  enriched: number
  with_poc: number
  poc_total: number
  lab_only: number
  by_source: { source: string; total: number; enriched: number; poc_total: number }[]
}

export interface IntelListResult {
  items: IntelItem[]
  total: number
  page: number
  pageSize: number
}

export interface IntelQuery {
  severity?: string
  source_name?: string
  cve?: string
  q?: string
  page?: number
  pageSize?: number
}

interface BackendIntelPage {
  code: number
  message: string
  data: IntelItem[]
  total: number
  page: number
  size: number
}

export const intelApi = {
  list: async (params: IntelQuery = {}): Promise<IntelListResult> => {
    const raw = (await api.get('/vuln-intel', {
      params: {
        severity: params.severity || undefined,
        source_name: params.source_name || undefined,
        cve: params.cve || undefined,
        q: params.q || undefined,
        page: params.page || 1,
        page_size: params.pageSize || 20,
      },
    })) as unknown as BackendIntelPage
    return {
      items: raw.data || [],
      total: raw.total || 0,
      page: raw.page || 1,
      pageSize: raw.size || 20,
    }
  },

  stats: async (): Promise<IntelStats> => {
    const raw = (await api.get('/vuln-intel/stats')) as unknown as ApiResponse<IntelStats>
    return raw.data
  },

  enrichmentStatus: async (): Promise<EnrichmentStatus> => {
    const raw = (await api.get('/enrichment/status')) as unknown as ApiResponse<EnrichmentStatus>
    return raw.data
  },

  // 富化会真实访问 GitHub API，可能耗时几十秒；超时单独放大。
  enrich: async (uniqueKey: string): Promise<{
    poc_count: number
    pocs: IntelPOC[]
    cvss_score: number
    cwes: string[]
    affected: string[]
    lab_only: boolean
  }> => {
    const raw = (await api.post(
      `/vuln-intel/${encodeURIComponent(uniqueKey)}/enrich`,
      {},
      { timeout: 120000 }
    )) as unknown as ApiResponse<{
      poc_count: number
      pocs: IntelPOC[]
      cvss_score: number
      cwes: string[]
      affected: string[]
      lab_only: boolean
    }>
    return raw.data
  },

  settings: async (): Promise<Record<string, unknown>> => {
    const raw = (await api.get('/vuln-intel/settings')) as unknown as ApiResponse<Record<string, unknown>>
    return raw.data
  },

  saveSettings: async (patch: Record<string, unknown>): Promise<Record<string, unknown>> => {
    const raw = (await api.put('/vuln-intel/settings', patch)) as unknown as ApiResponse<Record<string, unknown>>
    return raw.data
  },

  matchAssets: async (days = 7, force = false): Promise<{ matched: number; matches: { cve: string; title: string; severity: string; sites: { site_id: number; host: string; product: string; evidence: string }[] }[] }> => {
    const raw = (await api.post('/vuln-intel/match-assets', { days, force }, { timeout: 120000 })) as unknown as ApiResponse<{ matched: number; matches: { cve: string; title: string; severity: string; sites: { site_id: number; host: string; product: string; evidence: string }[] }[] }>
    return raw.data
  },

  triggerPoll: async (): Promise<{ new: number; updated: number; failed: number; sources: number }> => {
    const raw = (await api.post('/vuln-intel/poll', {}, { timeout: 320000 })) as unknown as ApiResponse<{
      new: number
      updated: number
      failed: number
      sources: number
    }>
    return raw.data
  },

  /** 发布实体的已验真载体到模板仓（走写入令牌） */
  publishCarrier: (vpId: string) =>
    api.post<unknown, ApiResponse<{ commit: string; path: string; carrier_id: number }>>(
      `/intel/entities/${vpId}/publish`,
    ),
}

// ---------------------------------------------------------------------------
// 统一情报实体态势（P01 总览）。路由：/api/intel/stats/*（契约 §D.2/§E.1）。
// 各端点对应总览页的一张卡片，前端按卡片独立加载与重试（UI-DESIGN §6.1）。
// 注：OverviewKpis 后端已回传全量字段（total/by_severity/hunting/归档与 KEV 计数
// 等，见 api/intel_v2_handler.go OverviewKpis），可选字段保留以兼容旧实例。
// ---------------------------------------------------------------------------

/** P01 四张 KPI + CoverageStrip 数据 */
export interface IntelOverviewKpis {
  total: number
  by_severity: { severity: IntelSeverity | string; count: number }[]
  hunting: number
  archived_valid?: number
  archived_t4?: number
  archived_t3?: number
  archive_mb?: number
  kev?: number
  poison_warning?: number
  noise_intercepted?: number
  /** CoverageStrip：覆盖数与基数 */
  cvss_covered?: number
  epss_covered?: number
  no_cve_sources?: number
}

/** 按日堆叠柱数据点；metric=poison 时为 passed/l1_blocked/l2_blocked 三段 */
export interface IntelTrendPoint {
  date: string
  critical: number
  high: number
  medium: number
  low: number
  passed?: number
  l1_blocked?: number
  l2_blocked?: number
}

/** 结构与风险分布：severity 口径含 T 级五格；poison 口径含 SABC 与三段计数 */
export interface IntelDistribution {
  metric: 'severity' | 'poison'
  severity?: { key: IntelSeverity | string; count: number; pct: number }[]
  tiers?: { tier: IntelMaturity | string; count: number }[]
  grades?: { grade: 'S' | 'A' | 'B' | 'C'; count: number }[]
  poison?: { clean: number; suspicious: number; blocked: number }
}

/** FeedList 行（最新收录 latest / 高价值发现 high_value） */
export interface IntelFeedItem {
  vp_id?: string
  title: string
  severity: IntelSeverity | string
  maturity: IntelMaturity | string
  kev: boolean
  /** 受影响组件首项（Affected[0]） */
  product?: string
  published_at: string
  source_url?: string
}

/** 投毒预警 & 噪音拦截（预警 = poison_risk≥40 实体数；拦截 = 最新审计 suspicious+dangerous 载体数）。
 *  后端还回传 poison_warning / noise_intercepted 同口径字段（intel_v2_handler.PoisonIntercept）。 */
export interface IntelPoisonIntercept {
  intercepted: number
  total: number
  poison_warning?: number
  noise_intercepted?: number
}

/** 情报覆盖（契约 §E.1；后端尚无对应端点，总览页用可派生口径拼装） */
export interface IntelCoverage {
  cvss_covered: number
  cve_total: number
  epss_covered: number
  no_cve_sources: number
  t4_count: number
}

export type IntelTrendMetric = 'severity' | 'poison'
export type IntelTrendDays = 7 | 14 | 30
export type IntelFeedKind = 'latest' | 'high_value'

/** 分页信封（/api/intel 列表，SuccessWithPagination） */
interface IntelV2Page<T> {
  code: number
  message: string
  data: T[]
  total: number
  page: number
  size: number
}

/** 情报模块的一个开关（GET / PUT /api/vuln-intel/settings 的 module_switches）。
 *  名称、顺序、默认值由后端给，前端不另抄一份；value 是字符串 "true" / "false" 或枚举值。 */
export interface IntelModuleSwitch {
  name: string
  key: string
  value: string
  default: string
  choices?: string[]
  label: string
  audit: boolean
}

interface IntelModuleSwitchEnvelope {
  module_switches?: IntelModuleSwitch[]
}

export const intelModuleApi = {
  switches: async (): Promise<IntelModuleSwitch[]> => {
    const raw = (await api.get('/vuln-intel/settings')) as unknown as ApiResponse<IntelModuleSwitchEnvelope>
    return raw.data.module_switches ?? []
  },
  /** patch：短名 → 新值（布尔开关给 boolean，枚举开关给字符串）。只传改动的项。 */
  save: async (patch: Record<string, boolean | string>): Promise<IntelModuleSwitch[]> => {
    const raw = (await api.put('/vuln-intel/settings', { module: patch })) as unknown as ApiResponse<IntelModuleSwitchEnvelope>
    return raw.data.module_switches ?? []
  },
}

export const intelStatsApi = {
  /** 四张 KPI 原始口径 */
  overviewKpis: async (): Promise<IntelOverviewKpis> => {
    const raw = (await api.get('/intel/stats/overview')) as unknown as ApiResponse<IntelOverviewKpis>
    return raw.data
  },

  /** 态势趋势（days 白名单 7/14/30；服务未装配时返回业务错误，卡片走错误态） */
  trends: async (params: { days: IntelTrendDays; metric: IntelTrendMetric }): Promise<IntelTrendPoint[]> => {
    const raw = (await api.get('/intel/stats/trends', { params })) as unknown as ApiResponse<IntelTrendPoint[]>
    return raw.data
  },

  /** 结构与风险分布（metric=poison 服务未装配时同上） */
  distribution: async (metric: IntelTrendMetric = 'severity'): Promise<IntelDistribution> => {
    const raw = (await api.get('/intel/stats/distribution', { params: { metric } })) as unknown as ApiResponse<IntelDistribution>
    return raw.data
  },

  /** Feed（kind=latest|high_value，limit 1–20 默认 5） */
  feeds: async (kind: IntelFeedKind, limit = 5): Promise<{ kind: IntelFeedKind; items: IntelFeedItem[] }> => {
    const raw = (await api.get('/intel/stats/feeds', { params: { kind, limit } })) as unknown as ApiResponse<{
      kind: IntelFeedKind
      items: IntelFeedItem[]
    }>
    return raw.data
  },

  /** 投毒预警 & 噪音拦截计数 */
  poisonIntercept: async (): Promise<IntelPoisonIntercept> => {
    const raw = (await api.get('/intel/stats/poison')) as unknown as ApiResponse<IntelPoisonIntercept>
    return raw.data
  },

  /** 派生口径：分层计数的轻量总数查询（page_size=1 只取 total）。
   *  tier=t2t4 → 本地有效归档（T2–T4）；without_cve=true → 无 CVE 实体数。 */
  filteredTotal: async (params: { tier?: string; maturity?: string; without_cve?: boolean }): Promise<number> => {
    const raw = (await api.get('/intel', {
      params: { ...params, page: 1, page_size: 1 },
    })) as unknown as IntelV2Page<unknown>
    return raw.total || 0
  },

  publishCarrier: (vpId: string) =>
    api.post<unknown, ApiResponse<{ commit: string; path: string; carrier_id: number }>>(
      `/intel/entities/${vpId}/publish`,
    ),
}

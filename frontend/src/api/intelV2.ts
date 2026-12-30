import api from '@/lib/api'
import type { ApiResponse } from '@/lib/api'

// 统一情报实体（v2）前端接口层。
// 类型与端点一一对应 docs/contracts/intel-module.md §E.1 / §D.1 / §D.2：
//   列表沿用既有 GET /vuln-intel（§D.3：响应行补 §B.1 新字段，前端直接消费）；
//   详情/载体/报文/研判走 /intel/* 新组；态势走 /intel/stats/*。
// 响应包 {code,message,data}（分页另带 total/page/size），axios 拦截器已把
// 业务错误（HTTP 200 + code≠0）转成 reject，这里只处理成功路径。
// 分析/归档类同步调用会跑满后端 120s 预算，超时单独放大（照抄 intel.ts enrich 的写法）。

// —— 枚举（§E.1；与 AGENTS.md §4.6 口径一致） ——

export type IntelSeverity = 'critical' | 'high' | 'medium' | 'low' | 'unknown'
export type IntelMaturity = 'T0' | 'T1' | 'T2' | 'T3' | 'T4'
export type VerifyForm = 'remote_http' | 'remote_net' | 'local' | 'logic' | 'unknown'
export type IntelArtifactKind = 'nuclei_yaml' | 'script' | 'http_pair' | 'advisory'
export type IntelArtifactPurpose = 'attack' | 'verify'
export type IntelAuditState = 'pending' | 'pass' | 'suspicious' | 'dangerous'

/** P02 顶部分层芯片（§B.1 IntelFilter.Tier 白名单） */
export type IntelTier = 'all' | 't4' | 't2t4' | 'hunting' | 't0'

/** 排序键（§B.1 IntelFilter.Sort 白名单：cve 默认（编号新→旧）/ urgency / first_seen / created） */
export type IntelSort = 'cve' | 'urgency' | 'first_seen' | 'created'

// —— 统一实体 ——

export interface IntelAliasRef {
  id_type: string
  id_value: string
  /** 来源（kernel 等）；后端 intelAliasesJSON 有值时才出现 */
  source?: string
}

/** 载体计数（归并器维护；archived＝已本地归档并过 L1 的份数） */
export interface IntelArtifactCounts {
  nuclei_yaml: number
  script: number
  http_pair: number
  advisory: number
  archived: number
}

/**
 * 统一情报实体。既有 /vuln-intel 行字段 + §E.1 扩展字段（全部可选，兼容旧响应）。
 * 与 api/intel.ts 的 IntelItem 是两个独立类型：本文件 severity 不含 'info'（§0.2-11）。
 */
export interface IntelItem {
  // —— 既有字段（intel.ts:15-38） ——
  /** 数据库行 id（intelEntityJSON 恒发；前端一般用 unique_key/vp_id 定位） */
  id?: number
  unique_key: string
  title: string
  description: string
  severity: IntelSeverity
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
  github_poc?: { full_name: string; url: string; stars: number; verdict: string; triage_score: number }[]
  // —— §E.1 扩展字段 ——
  vp_id?: string
  maturity?: IntelMaturity
  /** 0–100 */
  urgency?: number
  kev?: boolean
  kev_date_added?: string | null
  /** 0–1；显示为百分数一位小数（§8） */
  epss?: number
  epss_percentile?: number | null
  summary_zh?: string
  verify_form?: VerifyForm
  first_seen_at?: string | null
  /** 0–100；null/缺省＝未研判 */
  ai_quality_score?: number | null
  /** 0–100；≥40 显示「疑似投毒」（§4.6） */
  poison_risk?: number
  /** 词库或资产命中任一（命中我方资产） */
  mine_hit?: boolean
  alias_ids?: IntelAliasRef[]
  artifact_counts?: IntelArtifactCounts
}

// —— 详情（D.1 GetEntity） ——

/**
 * 详情响应的 kv 对象（api/intel_v2_handler.go intelKvJSON 的实际字段，全部可选：
 * 条件字段只在有值时输出）。展示所需数据均可从 entity 派生，前端当前不消费 kv。
 */
export interface IntelKvPanel {
  source_name?: string
  source_url?: string
  verify_form?: VerifyForm
  kev?: boolean
  severity?: IntelSeverity
  maturity?: IntelMaturity
  urgency?: number
  poison_risk?: number
  disclosure?: string
  tags?: string[]
  references?: string[]
  affected?: string[]
  cwes?: number[]
  epss?: number
  epss_percentile?: number
  kev_date_added?: string
  first_seen_at?: string
  cvss_score?: number
  cvss_vector?: string
}

/** GetEntity 响应（api/intel_v2_handler.go GetEntity）：真实载体计数在顶层，
 *  entity.artifact_counts 是零值占位（列表接口才有真实行级计数）。 */
export interface IntelDetail {
  entity: IntelItem
  kv: IntelKvPanel
  /** 分类型载体计数（真实值） */
  artifact_counts: IntelArtifactCounts
  /** 已归档载体数（真实值） */
  archived: number
}

// —— 载体（D.1 artifacts / artifact / snapshots / content） ——

/** 载体行（api/intel_v2_handler.go intelPocJSON）。质量分 / 投毒风险在审计结果里
 *  （IntelAudit），载体行本身不带；快照数只在载体详情响应顶层（snapshot_count）。 */
export interface IntelArtifact {
  id: number
  intel_id: number
  kind: IntelArtifactKind
  purpose: IntelArtifactPurpose
  origin: string
  /** 外部唯一键（GitHub 仓库名等） */
  external_key: string
  title: string
  repo_full_name: string
  repo_path: string
  url: string
  stars: number
  verdict: string
  triage_score: number
  audit_state: IntelAuditState
  verified: boolean
  verified_at?: string
  lang: string
  best: boolean
  created_at: string
  updated_at: string
}

/** 载体详情（GetArtifact）：载体列 ＋ 全部审计 ＋ 快照历史 ＋ 快照数 */
export interface IntelArtifactDetail extends IntelArtifact {
  audits: IntelAudit[]
  snapshots: IntelArtifactSnapshot[]
  snapshot_count: number
}

export interface IntelArtifactSnapshot {
  id: number
  poc_id: number
  repo: string
  commit_sha: string
  version: string
  size_bytes: number
  sha256: string
  /** 相对进程工作目录的归档路径（前端不消费，只用于后端定位） */
  storage_path?: string
  file_count: number
  created_at: string
}

export interface SnapshotFile {
  path: string
  size_bytes: number
}

/** artifactContent 的响应体：文本内容（truncated=后端截断超长文件） */
export interface IntelArtifactContent {
  content: string
  truncated?: boolean
}

// —— HTTP 报文（D.1 http-pairs） ——

export interface IntelHttpPair {
  id: number
  poc_id?: number
  title: string
  /** 变量表是扁平 jsonb（变量名 → 值），模板 variables ＋ 请求里出现的 {{标记}} */
  variables: Record<string, string>
  raw_request: string
  expected_response: string
  match_rules: string[]
  curl: string
  created_at?: string
  updated_at?: string
}

// —— 审计（D.1 audits；P03 报告卡 + P06 行号标记） ——

export interface IntelAuditHit {
  file: string
  line: number
  rule: string
  snippet: string
}

export interface IntelAudit {
  id: number
  poc_id: number
  level: 'L1' | 'L2'
  risk_level: 'safe' | 'suspicious' | 'dangerous'
  poison_risk: number
  quality_score: number
  quality_grade: string
  hits: IntelAuditHit[]
  model: string
  reason: string
  created_at: string
  /** 实体审计列表（GET /entities/:vpId/audits）附带：载体标题与类型 */
  poc_title?: string
  poc_kind?: string
}

// —— AI 研判（D.1 analysis / analyze） ——

export interface IntelAnalysisEvidence {
  quote: string
  source_url: string
  found: boolean
}

export interface IntelAnalysis {
  vp_id: string
  /** Markdown；渲染必须带 AI 标识（MarkdownLite，禁原始 HTML，§9.2） */
  report_md: string
  quality_score: number | null
  poison_risk: number
  evidence: IntelAnalysisEvidence[]
  model: string
  updated_at: string
}

/** 手动触发研判（POST analyze）的同步返回：不带 model / updated_at（尚未落库回读），
 *  多出摘要、用量与 AI 标识（api/intel_v2_handler.go Analyze）。 */
export interface IntelAnalyzeResult {
  vp_id: string
  report_md: string
  quality_score: number
  poison_risk: number
  summary_zh: string
  evidence: IntelAnalysisEvidence[]
  usage: { calls: number; prompt_tokens: number; completion_tokens: number; cost_usd: number }
  ai_generated: true
}

/** 批量归档（POST entities/:vpId/archive）的结论（service IntelArchiveResult） */
export interface IntelArchiveResult {
  vp_id: string
  archived: number
  already: number
  skipped: number
  maturity: string
  details?: string[]
}

/** 防投毒审计（POST entities/:vpId/audit）的单载体结论（service IntelAuditResult） */
export interface IntelAuditOutcome {
  poc_id: number
  level: 'L1' | 'L2'
  risk_level: 'safe' | 'suspicious' | 'dangerous'
  poison_risk: number
  quality_score: number
  quality_grade: string
  hits: IntelAuditHit[]
  model?: string
  reason: string
}

/** 发布到模板仓（POST entities/:vpId/publish）的结论（service IntelPublishResult） */
export interface IntelPublishResult {
  /** 远端新 commit（空＝没推成） */
  commit: string
  /** 模板仓内路径 */
  path: string
  /** template.Validate 通过 */
  validated: boolean
  /** 非空＝跳过原因 */
  skipped?: string
}

// —— 资产暴露面排查指纹（D.1 exposure-queries；仅返回 syntax_valid=true） ——

export interface ExposureQuery {
  engine: 'fofa' | 'hunter'
  query: string
  syntax_valid: boolean
}

// —— 态势（D.2 stats） ——

export interface IntelOverviewKpis {
  total: number
  by_severity: { severity: IntelSeverity; count: number }[]
  archived_valid: number
  archived_t4: number
  archived_t3: number
  archive_mb: number
  hunting: number
  kev: number
  poison_warning: number
  noise_intercepted: number
  /** CoverageStrip：覆盖数与基数（cvss_covered / epss_covered / no_cve_sources） */
  cvss_covered?: number
  epss_covered?: number
  no_cve_sources?: number
}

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

export interface IntelDistribution {
  metric: 'severity' | 'poison'
  severity?: { key: IntelSeverity; count: number; pct: number }[]
  tiers?: { tier: IntelMaturity; count: number }[]
  grades?: { grade: 'S' | 'A' | 'B' | 'C'; count: number }[]
  poison?: { clean: number; suspicious: number; blocked: number }
}

export interface IntelFeedItem {
  vp_id?: string
  title: string
  severity: IntelSeverity
  maturity: IntelMaturity
  kev: boolean
  /** 受影响组件首项（Affected[0]） */
  product?: string
  published_at: string
  source_url?: string
}

export interface IntelCoverage {
  cvss_covered: number
  cve_total: number
  epss_covered: number
  no_cve_sources: number
  t4_count: number
}

// —— 分页壳（utils.SuccessWithPagination：{code,message,data,total,page,size}） ——

interface BackendPage<T> {
  code: number
  message: string
  data: T[]
  total: number
  page: number
  size: number
}

export interface IntelListQuery {
  q?: string
  severity?: IntelSeverity | ''
  /** 分层芯片：all/t4/t2t4/hunting/t0（§B.1 Tier） */
  tier?: IntelTier
  /** 仅无 CVE 洞 */
  without_cve?: boolean
  /** 命中我方资产（词库或资产命中任一） */
  mine_hit?: boolean
  /** first_seen_at 年份，YYYY */
  year?: string
  sort?: IntelSort
  page?: number
  pageSize?: number
}

export interface IntelListResult {
  items: IntelItem[]
  total: number
  page: number
  pageSize: number
}

/** 高危待捕队列查询（GET /intel/hunting） */
export interface IntelHuntingQuery {
  page?: number
  pageSize?: number
}

/** 载体列表查询（GET /intel/entities/:vpId/artifacts） */
export interface IntelArtifactQuery {
  kind?: IntelArtifactKind
  purpose?: IntelArtifactPurpose
  audit_state?: IntelAuditState
  page?: number
  pageSize?: number
}

const LONG_TIMEOUT = 120000

// —— 归一化小工具 ——

/** artifactContent 兼容两种后端形态：data 为 {content} 或直接是字符串 */
function normalizeContent(raw: ApiResponse<unknown>): IntelArtifactContent {
  if (typeof raw.data === 'string') return { content: raw.data }
  const d = (raw.data ?? {}) as Partial<IntelArtifactContent>
  return { content: typeof d.content === 'string' ? d.content : '', truncated: d.truncated }
}

export const intelV2Api = {
  // —— 列表（D.1 GET /intel 统一实体列表；mine_hit 在请求参数里叫 mine） ——
  list: async (params: IntelListQuery = {}): Promise<IntelListResult> => {
    // D.1 GET /intel（统一实体口径）：tier / year / sort / without_cve / mine
    // 只有这个接口认；旧 /vuln-intel 是源记录口径，会忽略这些参数。
    const raw = (await api.get('/intel', {
      params: {
        q: params.q || undefined,
        severity: params.severity || undefined,
        tier: params.tier && params.tier !== 'all' ? params.tier : undefined,
        without_cve: params.without_cve ? 'true' : undefined,
        mine: params.mine_hit ? 'true' : undefined,
        year: params.year || undefined,
        sort: params.sort || undefined,
        page: params.page || 1,
        page_size: params.pageSize || 20,
      },
    })) as unknown as BackendPage<IntelItem>
    return {
      items: raw.data || [],
      total: raw.total || 0,
      page: raw.page || 1,
      pageSize: raw.size || 20,
    }
  },

  /** 高危待捕追踪队列（GET /intel/hunting，分页） */
  hunting: async (params: IntelHuntingQuery = {}): Promise<IntelListResult> => {
    const raw = (await api.get('/intel/hunting', {
      params: { page: params.page || 1, page_size: params.pageSize || 20 },
    })) as unknown as BackendPage<IntelItem>
    return {
      items: raw.data || [],
      total: raw.total || 0,
      page: raw.page || 1,
      pageSize: raw.size || 20,
    }
  },

  // —— 详情（D.1） ——
  entity: async (vpId: string): Promise<IntelDetail> => {
    const raw = (await api.get(
      `/intel/entities/${encodeURIComponent(vpId)}`
    )) as unknown as ApiResponse<IntelDetail>
    return raw.data
  },

  artifacts: async (vpId: string, params: IntelArtifactQuery = {}): Promise<Omit<IntelListResult, 'items'> & { items: IntelArtifact[] }> => {
    const raw = (await api.get(`/intel/entities/${encodeURIComponent(vpId)}/artifacts`, {
      params: {
        kind: params.kind || undefined,
        purpose: params.purpose || undefined,
        audit_state: params.audit_state || undefined,
        page: params.page || 1,
        page_size: params.pageSize || 100,
      },
    })) as unknown as BackendPage<IntelArtifact>
    return {
      items: raw.data || [],
      total: raw.total || 0,
      page: raw.page || 1,
      pageSize: raw.size || 100,
    }
  },

  /** 载体详情：响应是 {artifact, audits, snapshots, snapshot_count}，这里摊平返回 */
  artifact: async (id: number): Promise<IntelArtifactDetail> => {
    const raw = (await api.get(`/intel/artifacts/${id}`)) as unknown as ApiResponse<{
      artifact: IntelArtifact
      audits: IntelAudit[]
      snapshots: IntelArtifactSnapshot[]
      snapshot_count: number
    }>
    const d = raw.data
    return { ...d.artifact, audits: d.audits || [], snapshots: d.snapshots || [], snapshot_count: d.snapshot_count ?? 0 }
  },

  /** 快照文件文本内容（只读渲染，§9 不做 HTML 解释） */
  artifactContent: async (id: number, path?: string, version?: number): Promise<IntelArtifactContent> => {
    const raw = (await api.get(`/intel/artifacts/${id}/content`, {
      params: { path: path || undefined, version: version || undefined },
    })) as unknown as ApiResponse<unknown>
    return normalizeContent(raw)
  },

  /** 最新快照的文件清单（GET content?list=1 的 files，P06 文件芯片 / 文件树数据源） */
  artifactFiles: async (id: number): Promise<SnapshotFile[]> => {
    const raw = (await api.get(`/intel/artifacts/${id}/content`, {
      params: { list: '1' },
    })) as unknown as ApiResponse<{ files?: SnapshotFile[] }>
    return raw.data?.files ?? []
  },

  snapshots: async (id: number): Promise<IntelArtifactSnapshot[]> => {
    const raw = (await api.get(`/intel/artifacts/${id}/snapshots`)) as unknown as
      ApiResponse<{ snapshots: IntelArtifactSnapshot[] }>
    return raw.data?.snapshots ?? []
  },

  // —— 触发类（管理员；真实出网/LLM 用量，120s） ——
  /** 归档单载体：返回落库的最新快照 */
  archiveArtifact: async (id: number): Promise<{ snapshot: IntelArtifactSnapshot }> => {
    const raw = (await api.post(`/intel/artifacts/${id}/archive`, {}, { timeout: LONG_TIMEOUT })) as unknown as
      ApiResponse<{ snapshot: IntelArtifactSnapshot }>
    return raw.data
  },

  archiveEntity: async (vpId: string, max = 20): Promise<IntelArchiveResult> => {
    const raw = (await api.post(
      `/intel/entities/${encodeURIComponent(vpId)}/archive`,
      { max },
      { timeout: LONG_TIMEOUT }
    )) as unknown as ApiResponse<IntelArchiveResult>
    return raw.data
  },

  /** 防投毒审计：results 为每载体的最新结论（取 length 即已审计载体数） */
  runAudit: async (vpId: string, withL2 = false): Promise<{ results: IntelAuditOutcome[] }> => {
    const raw = (await api.post(
      `/intel/entities/${encodeURIComponent(vpId)}/audit`,
      { with_l2: withL2 },
      { timeout: LONG_TIMEOUT }
    )) as unknown as ApiResponse<{ results: IntelAuditOutcome[] }>
    return raw.data
  },

  analyze: async (vpId: string): Promise<IntelAnalyzeResult> => {
    const raw = (await api.post(
      `/intel/entities/${encodeURIComponent(vpId)}/analyze`,
      {},
      { timeout: LONG_TIMEOUT }
    )) as unknown as ApiResponse<IntelAnalyzeResult>
    return raw.data
  },

  generateExposure: async (vpId: string): Promise<ExposureQuery[]> => {
    const raw = (await api.post(
      `/intel/entities/${encodeURIComponent(vpId)}/exposure-queries`,
      {},
      { timeout: LONG_TIMEOUT }
    )) as unknown as ApiResponse<{ queries: ExposureQuery[] }>
    return raw.data?.queries ?? []
  },

  publishArtifact: async (pocId: number): Promise<IntelPublishResult> => {
    // 载体级发布与归档同构：POST /intel/artifacts/:id/publish
    const raw = (await api.post(`/intel/artifacts/${pocId}/publish`)) as unknown as
      ApiResponse<IntelPublishResult>
    return raw.data
  },

  // —— 读取类（D.1） ——
  httpPairs: async (vpId: string): Promise<IntelHttpPair[]> => {
    const raw = (await api.get(
      `/intel/entities/${encodeURIComponent(vpId)}/http-pairs`
    )) as unknown as ApiResponse<{ pairs: IntelHttpPair[] }>
    return raw.data?.pairs ?? []
  },

  /** 静态推演 HTTP 报文（不发包，§9）；登录即可用。返回只含本轮推演条数，报文经 httpPairs 重取 */
  deriveHttpPairs: async (vpId: string): Promise<{ derived: number }> => {
    const raw = (await api.post(
      `/intel/entities/${encodeURIComponent(vpId)}/http-pairs/derive`,
      {},
      { timeout: LONG_TIMEOUT }
    )) as unknown as ApiResponse<{ derived: number }>
    return raw.data
  },

  audits: async (vpId: string): Promise<IntelAudit[]> => {
    const raw = (await api.get(
      `/intel/entities/${encodeURIComponent(vpId)}/audits`
    )) as unknown as ApiResponse<{ audits: IntelAudit[] }>
    return raw.data?.audits ?? []
  },

  analysis: async (vpId: string): Promise<IntelAnalysis | null> => {
    const raw = (await api.get(
      `/intel/entities/${encodeURIComponent(vpId)}/analysis`
    )) as unknown as ApiResponse<IntelAnalysis | null>
    return raw.data ?? null
  },

  exposureQueries: async (vpId: string): Promise<ExposureQuery[]> => {
    const raw = (await api.get(
      `/intel/entities/${encodeURIComponent(vpId)}/exposure-queries`
    )) as unknown as ApiResponse<{ queries: ExposureQuery[] }>
    return raw.data?.queries ?? []
  },

  // —— 离线案件 zip（Content-Disposition 附件，服务端生成，§9.4） ——
  exportCase: async (vpId: string): Promise<void> => {
    const blob = await api.get<unknown, Blob>(`/intel/entities/${encodeURIComponent(vpId)}/case`, {
      responseType: 'blob',
      timeout: LONG_TIMEOUT,
    })
    const url = window.URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${vpId}-case-${new Date().toISOString().slice(0, 10)}.zip`
    document.body.appendChild(a)
    a.click()
    a.remove()
    window.URL.revokeObjectURL(url)
  },

  // —— 态势（D.2；P01/P02 各卡片独立加载重试） ——
  overviewKpis: async (): Promise<IntelOverviewKpis> => {
    const raw = (await api.get('/intel/stats/overview')) as unknown as ApiResponse<IntelOverviewKpis>
    return raw.data
  },

  trends: async (params: { days?: 7 | 14 | 30; metric?: 'severity' | 'poison' } = {}): Promise<IntelTrendPoint[]> => {
    const raw = (await api.get('/intel/stats/trends', {
      params: { days: params.days || 14, metric: params.metric || 'severity' },
    })) as unknown as ApiResponse<IntelTrendPoint[]>
    return raw.data || []
  },

  distribution: async (metric: 'severity' | 'poison' = 'severity'): Promise<IntelDistribution> => {
    const raw = (await api.get('/intel/stats/distribution', {
      params: { metric },
    })) as unknown as ApiResponse<IntelDistribution>
    return raw.data
  },

  feeds: async (kind: 'latest' | 'high_value', limit = 5): Promise<IntelFeedItem[]> => {
    const raw = (await api.get('/intel/stats/feeds', {
      params: { kind, limit },
    })) as unknown as ApiResponse<{ kind: string; items: IntelFeedItem[] }>
    return raw.data?.items ?? []
  },

  poisonIntercept: async (): Promise<{ poison_warning: number; noise_intercepted: number }> => {
    const raw = (await api.get('/intel/stats/poison')) as unknown as ApiResponse<{
      poison_warning: number
      noise_intercepted: number
    }>
    return raw.data
  },
}

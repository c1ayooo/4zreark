import api from '@/lib/api'

export interface AssetEndpoint {
  scheme: string
  port: number
  status_code: number
}

/** 站点下的 path 层级（爬虫 / 目录扫描产物），与入口(scheme+port)、原始记录(证据)分层存放 */
export interface SiteRoute {
  id: number
  site_id: number
  project_id: number
  method: string
  path: string
  status_code: number
  source: string
  first_seen: string
  last_seen: string
}

export interface Site {
  id: number
  project_id: number
  project_code: string
  project_name: string
  host: string
  port: number
  protocol: string
  /** 历史展示/索引字段（可能是完整入口 URL，会被后续证据覆盖） */
  value: string
  /** 权威可请求主入口 URL */
  url: string
  ip: string
  http_status: number
  title: string
  icon_sha256: string
  technology_stack: string[]
  discovery_type: string
  state: string
  consecutive_failures: number
  retry_step: number
  cleanup_eligible: boolean
  verification_status: string
  verification_reason: string
  attempts: number
  max_attempts: number
  first_seen: string
  last_seen: string
  verified_at: string | null
  next_verification_at: string | null
  /** 页面正文提取的 ICP 备案/许可证号（多号逗号分隔） */
  icp?: string
  icp_seen_at?: string
  /** 治理四件套：星标 / 标签 / 备注 / 忽略（人工运营字段） */
  starred: boolean
  tags: string[]
  note: string
  /** 已忽略的资产默认从列表与拓扑隐藏，只有「已忽略」视图可见 */
  ignored: boolean
  /** 站点当前证书到期时间（指纹扫描顺带采集，未采集为空） */
  cert_not_after?: string | null
  /** 人工删除保护期截止时间（POST /assets/:id/protect 设置，unprotect 解除）；未设置或已过期为空 */
  protected_until?: string | null
  /** 最新站点截图的内容寻址引用（手动截图与流水线钩子共写）；空＝还没截过图 */
  screenshot_sha256?: string
  /** 存活分级（真实探测写回）：business/auth_blocked/app_error/not_found/app_not_ready/unreachable/unknown */
  alive_level?: string
  /** 抗扫形态判定（目录扫描的随机路径探针写回）：nil/缺省＝尚未判定 */
  soft404_verdict?: {
    class?: string
    owner?: string
    layer?: string
    status?: number
    scannable?: boolean
    reason?: string
    title?: string
    body_len?: number
    probes?: number
    server?: string
  } | null
  /** 站点的全部入口。站点按 host 归并，端口视图只能从这里读。 */
  endpoints: AssetEndpoint[]
  /** 读时按观测证据实时评分（0-100 / p0-p4），不落库 */
  risk_score: number
  priority: string
  /** 评分因子明细：为什么是这个档位 */
  risk_factors?: RiskFactor[]
  endpoint_count: number
  record_count: number
  fingerprint_count: number
  last_record_at?: string
  /** 行内最近记录：仅 with_recent=1 时返回 */
  recent_records?: AssetRawRecord[]
}

export interface RiskFactor {
  factor: string
  points: number
  detail: string
}

/** kind=domain 的一行 */
export interface DomainRow {
  host: string
  site_count: number
  project_id: number
  project_code: string
  project_name: string
  reachable_count: number
  last_seen: string
  /** sort=risk 时的聚合风险（归属站点的最高分） */
  risk_score?: number
  priority?: string
}

/** kind=ip 的一行 */
export interface IPRow {
  ip: string
  site_count: number
  domain_count: number
  project_id: number
  last_seen: string
  /** sort=risk 时的聚合风险（归属站点的最高分） */
  risk_score?: number
  priority?: string
}

/** site_group=0（展开到入口）的一行 */
export interface EndpointRow {
  site_id: number
  host: string
  port: number
  protocol: string
  value: string
  title: string
  http_status: number
  state: string
  alive_level?: string
  project_id: number
  project_name: string
  record_count: number
  last_seen: string
}

/** 按图标聚类的一行（view=icons） */
export interface IconCluster {
  icon_sha256: string
  icon_mmh3: number
  site_count: number
  sample_host: string
  sample_title: string
  last_seen: string
}

/** 按技术栈聚类的一行（view=technologies） */
export interface TechCluster {
  name: string
  site_count: number
}

/** 「按指纹筛选」下拉候选：指纹规则名 / 技术栈名 + 命中站点数 */
export interface AppOption {
  name: string
  category: string
  site_count: number
}

export interface ConnectivityPolicy {
  failure_threshold: number
  first_hours: number
  second_hours: number
  repeat_hours: number
  cleanup_days: number
  auto_cleanup: boolean
}

export type AssetKind = 'site' | 'domain' | 'ip' | 'record'
export type AssetCatalog = 'all' | 'verified' | 'candidates'
export type AssetView = '' | 'clues' | 'candidates' | 'lost' | 'interfaces' | 'crawler' | 'icons' | 'technologies' | 'apps' | 'media' | 'ignored'

/**
 * 四档范围（ARL-Next，UI-DESIGN §6.10）：project=指定资产组（默认，兼容旧行为）、
 * group=按集团（需 group_id）、managed=已纳管（state=reachable）、all=全库（仅 admin/operator）。
 */
export type AssetScopeTier = 'project' | 'group' | 'managed' | 'all'

/** 六个补充维度（服务/证书/文件泄露/C段/指纹统计/WIH），与 /assets/dimensions/* 一一对应 */
export type AssetDimension = 'service' | 'cert' | 'fileleak' | 'cip' | 'statfinger' | 'wih'

export interface RawRecordRow {
  id: number
  site_id: number
  project_id: number
  project_code: string
  project_name: string
  source: string
  /** 发现这条记录的采集器（katana/dirscan/wih…），历史记录可能为空 */
  collector?: string
  host: string
  port: number
  protocol: string
  value: string
  status_code: number
  title: string
  ip: string
  server: string
  method: string
  is_interface: boolean
  is_crawler: boolean
  technology_stack: string[]
  observed_at: string
  resource_type: 'record'
}

export interface AssetPage {
  items: (Site | DomainRow | IPRow | EndpointRow | RawRecordRow)[]
  total: number
  page: number
  page_size: number
  kind: AssetKind
  catalog: string
  view: string
  lifecycle: string
  site_group: boolean
  /** 四档范围回显（scope_tier 引入后新增；旧响应无此字段） */
  scope_tier?: AssetScopeTier
  /** 实际生效的排序（risk 表示按评分倒序） */
  sort?: string
  /** false 表示这个视图还没实现，note 里写了替代接口或无数据源 */
  view_supported: boolean
  note?: string
  connectivity_policy?: ConnectivityPolicy
  /** keyset 分页游标；空字符串表示没有下一页 */
  next_cursor?: string
  has_more?: boolean
}

export interface ProbeEndpointResult {
  scheme: string
  port: number
  outcome: string
  reason_code: string
  status_code: number
  addr: string
  elapsed_ms: number
  detail: string
}

export interface ProbeReport {
  site_id: number
  host: string
  verdict: 'reachable' | 'unreachable' | 'inconclusive'
  reason_code: string
  status_code: number
  endpoints: ProbeEndpointResult[]
  tech?: string[]
  matched_rules?: string[]
}

export interface OverviewData {
  projects: number
  assets: number
  domains: number
  sites: number
  verified_sites: number
  record_count: number
  lost_count: number
  new_today: number
  technology_counts: { key: string; name: string; site_count: number }[]
  /** 原始记录按采集来源的分布（Top8），支撑「按来源聚合」概览 */
  source_counts?: { source: string; count: number }[]
  recent_events: {
    id: number
    event_type: string
    title: string
    asset_value: string
    project_name: string
    created_at: string
  }[]
}

export interface AssetProject {
  id: number
  code: string
  name: string
  region: string
  description: string
  homepage_url: string
  color: string
  collection_paused: boolean
  cycle_interval_days: number
  asset_count: number
  record_count: number
  lost_count: number
}

export interface AssetQueryParams {
  page?: number
  page_size: number
  /** keyset 分页；传空字符串表示第一页 */
  cursor?: string
  q?: string
  project_id?: number
  kind?: AssetKind
  catalog?: AssetCatalog
  view?: AssetView
  site_group?: 0 | 1
  /** 四档范围；缺省 project（指定资产组档，行为与四档引入前一致） */
  scope_tier?: AssetScopeTier
  /** scope_tier=group 时必填 */
  group_id?: number
  /** group 档可见性校验用；单工作区部署留空走默认工作区 */
  workspace_id?: string
  /** 按站点笔记过滤：true=有笔记、false=无笔记、缺省不过滤 */
  has_note?: boolean
  /** risk=按资产 P0-P4 评分倒序；缺省按首次发现时间 */
  sort?: 'risk'
  /** 站点列表顺带返回每站最近几条采集证据 */
  with_recent?: 1
  recent_limit?: number
  /** 只看星标资产 */
  starred?: boolean
  /** 按标签精确筛选 */
  tag?: string
}

// —— 六个补充维度（ARL-Next 12 维视图的 P2 新增档，UI-DESIGN §6.10）——
// 全部只读 project 维度（project_id 必带，维度口径不跨项目），分页 {code,message,data,total,page,size}。

/** 分页响应通用形状（utils.SuccessWithPagination） */
export interface DimensionPage<T> {
  code: number
  message: string
  data: T[]
  total: number
  page: number
  size: number
}

/** 公共维度查询参数：project_id 必带；q 各维度各自字段 ILIKE */
export interface DimensionQueryBase {
  project_id: number
  q?: string
  page?: number
  page_size?: number
}

/** 服务维度行（site_endpoints 已识别行，service<>''） */
export interface ServiceDimRow {
  endpoint_id: number
  site_id: number
  site_host: string
  site_title: string
  scheme: string
  host: string
  port: number
  status_code: number
  service: string
  product: string
  version: string
  last_seen_at: string
}

/** 证书维度行（sites 证书富化列，按 cert_not_after 升序 nulls last） */
export interface CertDimRow {
  site_id: number
  host: string
  url: string
  protocol: string
  port: number
  http_status: number
  cert_org: string
  cert_sha256: string
  cert_not_after: string | null
  days_left: number
  state: string
  last_seen: string
}

/** 文件泄露维度行（scan_results type='fileleak'，created_at 降序） */
export interface FileLeakDimRow {
  id: string
  task_id: string
  host: string
  url: string
  kind: string
  name: string
  severity: string
  status_code: number
  length: number
  source: string
  created_at: string
}

/** WIH 维度行（scan_results type='url' source='wih'，created_at 降序） */
export interface WihDimRow {
  id: string
  task_id: string
  host: string
  url: string
  method: string
  status_code: number
  content_type: string
  length: number
  verified: boolean
  server: string
  allow: string
  created_at: string
}

/** C 段维度行（视图 asset_cip_stats，ip_count 降序） */
export interface CipDimRow {
  cidr: string
  ip_count: number
  host_count: number
  last_seen: string | null
}

/** 指纹统计维度行（视图 asset_fingerprint_stats，site_count 降序） */
export interface StatfingerDimRow {
  rule_id: string
  rule_name: string
  category: string
  rule_source: string
  enabled: boolean
  site_count: number
  last_observed_at: string | null
}

// —— 资产画像（ARL-Next ChainDrawer，UI-DESIGN §6.11）——

/** 画像单段：count=null 表示该段查询失败（前端显示「—」而非 0），段内 error 带文案 */
export interface AssetProfileSection {
  count: number | null
  items: unknown[]
  error?: string
}

export interface AssetProfile {
  site_id: number
  project_id: number
  host: string
  root_domain: string
  ip?: string
  cert_org?: string
  generated_at: string
  limit: number
  /** 11 段计数平铺：site/domain/ip/cert/service/fileleak/url/cip/stat_finger/wih/vuln */
  counts: Record<string, number | null>
  dimensions: Record<string, AssetProfileSection>
}

/** 站点段条目 */
export interface ProfileSiteItem {
  id: number
  url: string
  title: string
  http_status: number
  state: string
  alive_level?: string
  ip?: string
  port: number
  protocol: string
}

/** 子域段条目 */
export interface ProfileDomainItem {
  host: string
  site_count: number
  last_seen: string
}

/** IP 段条目 */
export interface ProfileIPItem {
  ip: string
  site_count: number
  host_count: number
}

/** 证书段条目 */
export interface ProfileCertItem {
  cert_sha256?: string
  cert_org?: string
  site_count: number
  not_after?: string
}

/** 服务段条目 */
export interface ProfileServiceItem {
  scheme: string
  port: number
  site_count: number
  status_code: number
}

/** 文件泄露段条目 */
export interface ProfileFileLeakItem {
  id: string
  url?: string
  host?: string
  name?: string
  kind?: string
  status_code: number
  created_at: string
}

/** URL 段条目（中心站点原始记录） */
export interface ProfileURLItem {
  url: string
  method?: string
  status_code: number
  collector?: string
  observed_at: string
}

/** C 段条目 */
export interface ProfileCipItem {
  ip: string
  site_count: number
  host_count: number
}

/** 指纹统计条目 */
export interface ProfileStatfingerItem {
  name: string
  site_count: number
  last_seen: string
}

/** WIH 段条目 */
export interface ProfileWihItem {
  url: string
  method?: string
  status_code: number
  observed_at: string
}

/** 风险段条目 */
export interface ProfileVulnItem {
  id: string
  name: string
  severity: string
  status: string
  target?: string
  created_at: string
}

/** 导出参数（CSV 单文件与 XLSX 工作簿共用）：与 GET /api/assets 列表同参，范围档同收口 */
export interface AssetXlsxExportParams {
  project_id?: number
  scope_tier?: AssetScopeTier
  group_id?: number
  workspace_id?: string
  q?: string
  catalog?: AssetCatalog
  view?: AssetView
  starred?: boolean
  tag?: string
  /** 只看有/无站点笔记（缺省不过滤；CSV/XLSX 同参） */
  has_note?: boolean
  sort?: 'risk'
}

export const assetApi = {
  overview: () => api.get<unknown, { code: number; data: OverviewData }>('/overview'),
  projects: () => api.get<unknown, { code: number; data: AssetProject[] }>('/projects'),
  list: (params: AssetQueryParams) =>
    api.get<unknown, { code: number; data: AssetPage }>('/assets', { params }),
  /** 图标聚类（T4 第二步） */
  icons: (params: { project_id?: number; q?: string; page?: number; page_size?: number }) =>
    api.get<unknown, { code: number; data: { items: IconCluster[]; total: number } }>('/assets/icons', {
      params,
    }),
  /** 技术栈聚类（T4 第二步） */
  technologies: (params: { project_id?: number; q?: string; page?: number; page_size?: number }) =>
    api.get<unknown, { code: number; data: { items: TechCluster[]; total: number } }>('/assets/technologies', {
      params,
    }),
  /** 「按指纹筛选」下拉候选：指纹规则命中与技术栈名并集，按站点数倒序 */
  apps: (params: { q?: string; limit?: number } = {}) =>
    api.get<unknown, { code: number; data: { items: AppOption[] } }>('/assets/apps', { params }),
  /** 图标字节地址（公开路由，可直接放 <img src>） */
  iconURL: (sha256: string) => `/api/asset-icons/${sha256}`,
  /** 服务端 CSV 导出：分页遍历全量（上限 10 万行），与 XLSX 同参（含四档范围） */
  exportCsv: (params: AssetXlsxExportParams = {}) =>
    api.get('/assets/export', { params, responseType: 'blob' }),
  /** 服务端 XLSX 多工作簿导出（ARL-Next P2）：与列表同参，概览/站点/子域/IP/服务/证书/文件泄露/WIH/漏洞八表 */
  exportAssetsXlsx: (params: AssetXlsxExportParams = {}) =>
    api.get('/exports/assets.xlsx', { params, responseType: 'blob' }),

  /** 资产画像：以站点为中心聚合 11 维计数与前 N 条（limit 1..50，默认 10） */
  profile: (id: number, limit = 10) =>
    api.get<unknown, { code: number; message: string; data: AssetProfile }>(`/assets/${id}/profile`, {
      params: { limit },
    }),

  // 六个补充维度：project_id 必带（维度口径不跨项目），page_size 上限 100
  dimService: (params: DimensionQueryBase & { service?: string; product?: string; version?: string }) =>
    api.get<unknown, DimensionPage<ServiceDimRow>>('/assets/dimensions/service', { params }),
  dimCert: (params: DimensionQueryBase & { org?: string; expiring_days?: number }) =>
    api.get<unknown, DimensionPage<CertDimRow>>('/assets/dimensions/cert', { params }),
  dimFileleak: (params: DimensionQueryBase & { severity?: string; kind?: string }) =>
    api.get<unknown, DimensionPage<FileLeakDimRow>>('/assets/dimensions/fileleak', { params }),
  dimWih: (params: DimensionQueryBase & { verified?: 0 | 1 }) =>
    api.get<unknown, DimensionPage<WihDimRow>>('/assets/dimensions/wih', { params }),
  dimCip: (params: DimensionQueryBase & { cidr?: string }) =>
    api.get<unknown, DimensionPage<CipDimRow>>('/assets/dimensions/cip', { params }),
  dimStatfinger: (params: DimensionQueryBase & { category?: string; enabled?: 0 | 1 }) =>
    api.get<unknown, DimensionPage<StatfingerDimRow>>('/assets/dimensions/statfinger', { params }),


  /** 资产星图：不分页、保留父子关系，供分层布局 */
  graph: (params: { project_id?: number; q?: string; mode?: 'summary' | 'full' } = {}) =>
    api.get<unknown, { code: number; data: AssetGraphData }>('/assets/graph', { params }),
  /** 资产详情：站点 + 入口 + 证据链（验证/指纹/原始记录/事件/关系） */
  detail: (id: number) =>
    api.get<unknown, { code: number; message: string; data: AssetDetail }>(`/assets/${id}`),
  records: (id: number, params: { cursor?: string; limit?: number; interface?: 1; crawler?: 1 } = {}) =>
    api.get<unknown, { code: number; data: AssetRecordsPage }>(`/assets/${id}/records`, { params }),
  /** 站点下的路由层级（后端 GET /assets/routes?site_id=） */
  routes: (siteId: number, limit = 200) =>
    api.get<unknown, { code: number; data: SiteRoute[] }>('/assets/routes', {
      params: { site_id: siteId, limit },
    }),
  checkQuery: (q: string) =>
    api.get<unknown, { code: number; data: { valid: boolean; compiled: string } }>('/assets/query-check', {
      params: { q },
    }),
  /** 人工判定，不发网络请求 */
  verify: (id: number, body: { reachable: boolean; status_code?: number; reason?: string }) =>
    api.post<unknown, { code: number; message: string }>(`/assets/${id}/verify`, body),
  /** 真实探测：服务端会发 HTTP 请求，并写回连通性、指纹与验证流水 */
  probe: (id: number) =>
    api.post<unknown, { code: number; message: string; data: ProbeReport }>(`/assets/${id}/probe`),
  /** 人工删除保护期（这段时间内不会被自动归档） */
  protect: (id: number, days = 90) =>
    api.post<unknown, { code: number; message: string }>(`/assets/${id}/protect`, { days }),
  /** 解除人工删除保护期（protected_until 置空，之后可删除） */
  unprotect: (id: number) =>
    api.post<unknown, { code: number; message: string }>(`/assets/${id}/unprotect`),
  /** 永久删除资产（排除非归属资产）：级联验证记录/变更事件/入口/指纹命中，原始记录保留 */
  delete: (id: number) => api.delete<unknown, { code: number; message: string }>(`/assets/${id}`),
  /** 治理操作：星标 / 标签 / 备注 / 忽略。字段可选，传了才改 */
  governance: (
    id: number,
    body: { starred?: boolean; tags?: string[]; note?: string; ignored?: boolean },
  ) => api.post<unknown, { code: number; message: string }>(`/assets/${id}/governance`, body),
  events: (limit = 50) => api.get<unknown, { code: number; data: { items: any[] } }>('/events', { params: { limit } }),
}

// ---- 资产星图（分层图）----

export type AssetGraphKind =
  | 'project'
  | 'root_domain'
  | 'subdomain'
  | 'ip'
  | 'service'
  | 'endpoint'
  | 'route'
  // 前端概览懒展开的「还有 N 个」聚合节点，不出现在后端数据里
  | 'more'

export type AssetGraphRel = 'owns' | 'contains' | 'resolves' | 'exposes' | 'routes'

export interface AssetGraphNode {
  key: string
  kind: AssetGraphKind
  label: string
  project_id?: number
  site_id?: number
  host?: string
  port?: number
  protocol?: string
  ip?: string
  title?: string
  status_code?: number
  method?: string
  path?: string
  state?: string
  verification_status?: string
  tech?: string[]
}

export interface AssetGraphEdge {
  src: string
  dst: string
  rel: AssetGraphRel
}

export interface AssetGraphData {
  nodes: AssetGraphNode[]
  edges: AssetGraphEdge[]
  /** 站点数超过上限时为 true，图只包含最近发现的那一批 */
  truncated: boolean
  limit: number
  /** 摘要模式：只含项目/根域名，子域/服务/入口折叠为 counts */
  summary?: boolean
  counts?: Record<string, Record<string, number>>
  totals?: Record<string, number>
}

// ---- 资产详情（证据链）----

export interface AssetVerification {
  id: number
  status: string
  reason_code: string
  http_status: number
  attempts: number
  detail: Record<string, unknown>
  observed_at: string
}

export interface AssetFingerprintHit {
  rule_id: string
  rule_name: string
  category: string
  observed_at: string
  record_id: number | null
  evidence: Record<string, unknown>
}

export interface AssetRawRecord {
  id: number
  source: string
  /** 发现这条记录的采集器（katana/dirscan/wih…），历史记录可能为空 */
  collector?: string
  host: string
  port: number
  protocol: string
  value: string
  status_code: number
  title: string
  ip: string
  method: string
  is_interface: boolean
  is_crawler?: boolean
  evidence: Record<string, unknown>
  observed_at: string
}

export interface AssetEvent {
  id: number
  event_type: string
  title: string
  before: Record<string, unknown>
  after: Record<string, unknown>
  record_id: number | null
  created_at: string
}

export interface AssetRelationEvidence {
  record_id: number
  source: string
  value: string
  note: string
  observed_at: string
}

export interface AssetRelation {
  id: number
  type: string
  key: string
  confidence: number
  peer: {
    id: number
    host: string
    value: string
    title: string
    ip: string
  }
  evidence: AssetRelationEvidence[]
}

export interface AssetVulnSummary {
  id: string
  name: string
  severity: string
  status: string
  type: string
  template_id: string
  target: string
  cve_ids: string[]
  created_at: string
}

export interface AssetDetail {
  site: Site
  verifications: AssetVerification[]
  fingerprints: AssetFingerprintHit[]
  records: AssetRawRecord[]
  events: AssetEvent[]
  relations: AssetRelation[]
  vulns: AssetVulnSummary[]
}

export interface AssetRecordsPage {
  items: AssetRawRecord[]
  next_cursor?: string
  has_more: boolean
}

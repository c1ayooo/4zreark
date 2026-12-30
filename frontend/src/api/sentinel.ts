import api, { ApiResponse } from '@/lib/api'
import { getErrorMessage } from '@/lib/errors'

/**
 * CommitSentinel（提交哨兵）：采集公开仓库提交 → 判定是否为安全修复 → 落地发现。
 * 后端：api/sentinel_handler.go，路由前缀 /api/sentinel。
 *
 * 约定：这里统一把 ApiResponse 解包成业务对象，页面不再写 `.data.data`。
 * 分页接口（commits/findings）后端用 SuccessWithPagination，total/page/size 在响应顶层。
 */

export interface SentinelOverview {
  repo_count: number
  today_commits: number
  security_fixes: number
  pending_commits: number
  queue_backlog: number
}

export interface SentinelRepo {
  id: string
  full_name: string
  clone_url: string
  default_branch: string
  branch: string
  interval_minutes: number
  enabled: boolean
  last_checked_at: string | null
  last_commit_sha: string
  /** 上次采集失败原因；空串表示正常 */
  last_error: string
  created_at: string
  updated_at: string
}

export interface SentinelCommit {
  id: number
  repo_id: string
  repo_full_name: string
  sha: string
  subject: string
  author_name: string
  committed_at: string
  files_changed: number
  additions: number
  deletions: number
  /** pending / judged / skipped / failed */
  status: string
  skip_reason: string
  judged: boolean
  is_security_fix: boolean
  vuln_class: string
  severity: string
  confidence: number
}

export interface SentinelCommitDetail {
  id: number
  repo_id: string
  repo_full_name: string
  sha: string
  author_name: string
  author_email: string
  committed_at: string
  subject: string
  message: string
  files_changed: number
  additions: number
  deletions: number
  diff: string
  status: string
  skip_reason: string
  created_at: string
}

/** 本次判定实际注入的一个技能。随判定记录落库，回看显示当时的技能，不随技能库后续改动漂移 */
export interface JudgmentSkillUsed {
  id: string
  name: string
  version: string
  /** 命中的信号数 × 10；显式指定不要求过线，分数可以为 0 */
  score: number
  /** 命中的信号：词信号在前、路径信号在后，同一信号只记一次；没有命中时为空数组 */
  matched: string[] | null
  /** signal＝信号过线自动入选；explicit＝点名（手动指定） */
  source: string
}

export interface SentinelJudgment {
  id: number
  commit_id: number
  model: string
  is_security_fix: boolean
  vuln_class: string
  severity: string
  confidence: number
  title: string
  reasoning: string
  /** 结构化证据：后端是 []string（真实 hunk 头），可能为 null */
  evidence: string[] | null
  /** 命中安全修复时展开的三段式说明（旧判定为空串） */
  attack_path: string
  impact: string
  fix_evidence: string
  /** 模型摘录的 diff 关键代码行，可能为 null */
  evidence_snippets: string[] | null
  /** 本次判定使用的技能；没有技能过线时为空数组，功能上线前的旧判定可能没有这个字段 */
  skills_used?: JudgmentSkillUsed[] | null
  partial: boolean
  prompt_tokens: number
  completion_tokens: number
  created_at: string
}

export type SentinelFindingStatus = 'open' | 'confirmed' | 'ignored' | 'resolved'

export interface SentinelFinding {
  id: number
  commit_id: number
  judgment_id: number | null
  vuln_class: string
  severity: string
  status: string
  title: string
  detail: string
  grade: string
  created_at: string
  updated_at: string
  /** 机器验证通过时间（靶场验证 / 差分复现），null = 尚未机器确认 */
  verified_at: string | null
  verified_by: string
  repo_id: string
  repo_full_name: string
  sha: string
  subject: string
  committed_at: string
  model: string
  /** 产物摘要（仅列表接口返回）：验证产物列与展开行用 */
  artifacts?: { id: number; kind: string; title: string; status: string }[]
}

/** 产物链（v0.3 §11.8）：draft → pending_review → verified / rejected → deprecated */
export type SentinelArtifactStatus = 'draft' | 'pending_review' | 'verified' | 'rejected' | 'deprecated'

export type SentinelArtifactKind = 'poc' | 'nuclei' | 'report' | 'patch' | 'repro_log'

export interface SentinelArtifact {
  id: number
  finding_id: number
  kind: SentinelArtifactKind
  title: string
  status: SentinelArtifactStatus
  path: string
  content: string
  created_at: string
  updated_at: string
}

export interface SentinelRun {
  id: number
  run_type: string
  repo_id: string | null
  status: string
  total: number
  processed: number
  failed: number
  last_seq: number
  error: string
  started_at: string | null
  finished_at: string | null
  created_at: string
}

export interface SentinelRunEvent {
  id: number
  run_id: number
  seq: number
  level: string
  kind: string
  message: string
  payload: unknown
  created_at: string
}

export interface SentinelCommitDetailBundle {
  commit: SentinelCommitDetail
  judgment: SentinelJudgment | null
  findings: SentinelFinding[]
}

/** 分页结果（已解包） */
export interface SentinelPaged<T> {
  list: T[]
  total: number
  page: number
  size: number
}

/** POC 靶场验证（Tier 3b）结论 */
export interface PocVerifyVerdict {
  passed: boolean
  verdict: 'vulnerable' | 'not_vulnerable' | 'error' | string
  reason: string
  env?: Record<string, unknown>
  exit_code?: number
  exec_detail?: string
}

/** 验证时间线上的一步 */
export interface PocVerifyStep {
  title: string
  detail?: string
  state: 'done' | 'fail' | 'info' | string
  time: string
}

/** 从 Markdown 利用文档（exploit-guide / repro-guide 等）解析出的结构化事实 */
export interface ExploitGuide {
  sources?: string[]
  title?: string
  prereq?: string
  scope?: string
  steps?: string[]
  requests?: string[]
  paths?: string[]
  cves?: string[]
  fix_check?: string
}

/** 一条发现的靶场验证完整状态（GET /sentinel/findings/:id/poc-verify） */
export interface PocVerifyStatus {
  finding_id: number
  /** 有可用 python-poc（自动模式下 draft 也算） */
  has_poc: boolean
  /** 有可用 nuclei 模板（同样可发起验证，内置 neutron 引擎执行） */
  has_nuclei: boolean
  /** 自动模式：产物就绪即自动排队验证，一次只跑一个 */
  auto_enqueue: boolean
  /** 已解析到利用方法 Markdown */
  has_guide: boolean
  /** 解析出的利用步骤 / 请求路径 / 请求示例 */
  exploit?: ExploitGuide | null
  /** finding 已机器验证 */
  verified: boolean
  /** 最近一次验证仍在执行 */
  running: boolean
  verify?: PocVerifyVerdict | null
  timeline?: PocVerifyStep[]
}

/** 高危发现统计（GET /sentinel/findings/summary） */
export interface FindingsSummary {
  high_risk: number
  verified: number
  confirmed: number
  pending_poc: number
}

/** SuccessWithPagination 的原始响应 */
interface SentinelPagedRaw<T> {
  code: number
  message: string
  data: T[]
  total: number
  page: number
  size: number
}

export interface CommitQuery {
  repo_id?: string
  status?: string
  sha?: string
  /** 只看判定命中的安全修复 */
  security_fix?: boolean
  /** 漏洞类型多选，逗号分隔（SQLI 自动连带历史 INJECTION） */
  vuln_class?: string
  /** 严重度下限：medium/high/critical */
  min_severity?: string
  since?: string
  until?: string
  page?: number
  size?: number
}

export interface FindingQuery {
  status?: string
  severity?: string
  vuln_class?: string
  min_severity?: string
  repo_id?: string
  /** 机器验证过滤："true"=已验证，"false"=未验证（高危工作台统计卡筛选） */
  verified?: string
  page?: number
  size?: number
}

/** 审计技能：只注入检查项与检索顺序，不改变工具权限。按需调用，没有默认技能 */
export interface SentinelSkill {
  id: string
  name: string
  version: string
  desc: string
  checks: number
  vuln_classes: string[]
  /** 词信号：命中提交内容 / 代码文本。后端恒下发数组（[] 而非 null） */
  signals: string[]
  /** 路径信号：命中变更文件路径。后端恒下发数组 */
  path_signals: string[]
}

export interface SentinelChatEvent {
  seq: number
  type: string
  payload: Record<string, unknown>
}

export interface SentinelChatReply {
  answer: string
  model: string
  skill: SentinelSkill | null
  usage: { in: number; out: number }
  events: SentinelChatEvent[]
}

/** 技能目录：只含启用项，不带 prompt。没有默认技能，所以不再下发 default_id */
export interface SentinelSkillCatalog {
  items: SentinelSkill[]
}

export interface SentinelRepoPayload {
  full_name?: string
  clone_url: string
  branch?: string
  interval_minutes?: number
  enabled?: boolean
}

const unwrap = <T>(p: Promise<ApiResponse<T>>) => p.then((r) => r.data)

const paged = <T>(p: Promise<SentinelPagedRaw<T>>): Promise<SentinelPaged<T>> =>
  p.then((r) => ({ list: r.data ?? [], total: r.total, page: r.page, size: r.size }))

/** 去掉空串/undefined 的查询参数，避免后端把空串当成有效筛选 */
function compactSentinelQuery(q: FindingQuery): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(q)) {
    if (typeof v === 'string' ? v !== '' : v != null) out[k] = String(v)
  }
  return out
}

/** responseType:'blob' 时 4xx/5xx 的 JSON 错误体也是 Blob，转回文本提取 message */
async function blobErrorMessage(e: unknown, fallback: string): Promise<string> {
  const data = (e as { response?: { data?: unknown } } | null | undefined)?.response?.data
  if (typeof Blob !== 'undefined' && data instanceof Blob) {
    try {
      const body = JSON.parse(await data.text()) as { message?: string }
      if (body.message) return body.message
    } catch {
      // 非 JSON 错误体，走默认文案
    }
  }
  return getErrorMessage(e, fallback)
}

/** 与后端 DownloadArtifact 的 filename 清洗一致：仅保留可打印 ASCII，兜底 artifact-{id} */
function artifactFilename(title: string, id: number): string {
  const clean = title
    .split('')
    .filter((c) => {
      const code = c.charCodeAt(0)
      return code > 32 && code < 127 && c !== '/' && c !== '\\'
    })
    .join('')
  return `${clean || `artifact-${id}`}.txt`
}

// ---------------------------------------------------------------- 仓级 AI 审计（契约 sentinel-audit.md）

/** 仓级审计会话：对仓库@SHA 的一次审计运行 */
export interface SentinelAuditSession {
  id: number
  repo_id: string
  repo_full_name: string
  sha: string
  branch: string
  mode: 'full' | 'incremental'
  base_sha: string
  scope: unknown
  status:
    | 'planning'
    | 'awaiting_approval'
    | 'running'
    | 'paused'
    | 'completed'
    | 'failed'
    | 'cancelled'
    | 'budget_exhausted'
  plan: unknown
  plan_status: 'pending' | 'approved' | 'rejected'
  auto_approve: boolean
  model: string
  budgets: Record<string, number>
  stats: {
    tokens_used?: number
    started_at?: string
    finished_at?: string
    units_total?: number
    units_done?: number
    chains_total?: number
    chains_done?: number
    findings?: number
  }
  run_id: number | null
  error: string
  created_by: string
  created_at: string
  updated_at: string
}

/** 审计链路计数（GetSession 附带） */
export interface SentinelAuditCounts {
  total: number
  pending: number
  running: number
  completed: number
  failed: number
  skipped: number
  vulnerable: number
  not_vulnerable: number
  inconclusive: number
  ai_confirmed: number
  ai_refuted: number
  tokens: number
  findings: number
}

/** 审计单元：计划展开后的语言 × 风险类别 */
export interface SentinelAuditUnit {
  id: number
  session_id: number
  language: string
  category: string
  risk_description: string
  reasoning_basis: string
  priority: number
  path_scope: string[]
  status: 'pending' | 'running' | 'completed' | 'failed' | 'skipped' | 'carried_over'
  sink_count: number
  chain_count: number
  carried_from: number | null
  error: string
  created_at: string
  updated_at: string
}

/** 链路节点（与后端 AuditNode 同形）；snippet 带行号前缀 */
export interface SentinelAuditNode {
  kind: 'source' | 'flow' | 'guard' | 'sink' | 'entry'
  path: string
  sha: string
  line_start: number
  line_end: number
  symbol?: string
  snippet?: string
  reason?: string
}

/** 链路：一条 Source→Sink 证据链 */
export interface SentinelAuditChain {
  id: number
  session_id: number
  unit_id: number
  finding_id: number | null
  status: 'pending' | 'running' | 'completed' | 'failed' | 'skipped'
  verdict: '' | 'vulnerable' | 'not_vulnerable' | 'inconclusive'
  confirmation_status: '' | 'not_run' | 'ai_confirmed' | 'ai_refuted' | 'inconclusive' | 'needs_review'
  confidence: number
  severity: string
  vuln_title: string
  vuln_detail: string
  nodes: SentinelAuditNode[]
  review: { latest?: Record<string, unknown>; history?: Record<string, unknown>[] }
  tokens: number
  error: string
  created_at: string
  updated_at: string
}

/** 会话事件（run_event 同形，kind 前缀 audit_*） */
export interface SentinelAuditEvent {
  id: number
  run_id: number
  seq: number
  level: 'info' | 'warn' | 'error'
  kind: string
  message: string
  payload: Record<string, unknown>
  created_at: string
}

/** 新建审计会话入参（budgets 缺项走平台默认） */
export interface SentinelAuditCreatePayload {
  repo_id: string
  sha: string
  mode?: 'full' | 'incremental'
  base_sha?: string
  scope?: { include?: string[]; exclude?: string[] }
  budgets?: Partial<{
    max_tokens: number
    max_tokens_per_chain: number
    max_chains_per_unit: number
    max_branch_fanout: number
    max_chain_depth: number
    max_wall_minutes: number
    tool_iterations: number
  }>
  model?: string
  auto_approve?: boolean
}

/** 仓库文件树条目 */
export interface SentinelTreeEntry {
  path: string
  size: number
}

/** 压缩包导入结果 */
export interface SentinelUploadResult {
  repo_id: string
  full_name: string
  branch: string
  synthesized: boolean
  found: number
  inserted: number
  enqueued_judge: number
  error: string
}

export const sentinelApi = {
  overview: () => unwrap(api.get<unknown, ApiResponse<SentinelOverview>>('/sentinel/overview')),

  repos: (keyword?: string) =>
    unwrap(
      api.get<unknown, ApiResponse<{ items: SentinelRepo[]; clone_hosts: string[] }>>('/sentinel/repos', {
        params: keyword ? { keyword } : undefined,
      }),
    ),
  listRepos: (keyword?: string) => sentinelApi.repos(keyword),

  createRepo: (body: SentinelRepoPayload) =>
    api.post<unknown, ApiResponse<SentinelRepo>>('/sentinel/repos', body),

  updateRepo: (
    id: string,
    body: {
      clone_url?: string
      branch?: string
      default_branch?: string
      interval_minutes?: number
      enabled?: boolean
    },
  ) => api.put<unknown, ApiResponse<null>>(`/sentinel/repos/${id}`, body),

  deleteRepo: (id: string) => api.delete<unknown, ApiResponse<null>>(`/sentinel/repos/${id}`),

  collectRepo: (id: string) => api.post<unknown, ApiResponse<null>>(`/sentinel/repos/${id}/collect`),

  /** 压缩包导入（zip/tar.gz/tgz/bundle，≤32MiB）：后端解包建 mirror 并入队判定 */
  importArchive: (name: string, file: File) => {
    const form = new FormData()
    form.append('name', name)
    form.append('file', file)
    return unwrap(
      api.post<unknown, ApiResponse<SentinelUploadResult>>('/sentinel/repos/import-archive', form, {
        timeout: 180_000,
      }),
    )
  },

  commits: (params: CommitQuery = {}) =>
    paged(api.get<unknown, SentinelPagedRaw<SentinelCommit>>('/sentinel/commits', { params })),
  listCommits: (params: CommitQuery = {}) => sentinelApi.commits(params),

  commit: (id: number) =>
    unwrap(
      api.get<unknown, ApiResponse<SentinelCommitDetailBundle>>(`/sentinel/commits/${id}`),
    ),
  commitDetail: (id: number) => sentinelApi.commit(id),

  judge: (id: number) => api.post<unknown, ApiResponse<unknown>>(`/sentinel/commits/${id}/judge`),
  judgeCommit: (id: number) => sentinelApi.judge(id),

  /** 提交维度的 AI 分析事件流（判定 + 高危产物流水线，正序），回放判定过程 */
  commitAIEvents: (id: number) =>
    unwrap(
      api.get<unknown, ApiResponse<{ events: SentinelRunEvent[] }>>(`/sentinel/commits/${id}/ai-events`),
    ),

  findings: (params: FindingQuery = {}) =>
    paged(api.get<unknown, SentinelPagedRaw<SentinelFinding>>('/sentinel/findings', { params })),

  /**
   * 发现报告导出（md / pdf）：走 api 实例带 Authorization 拿 blob 再触发下载，
   * 同 downloadArtifact 套路。PDF 后端用 chrome 无头转换，耗时较长。
   */
  exportFindings: async (format: 'md' | 'pdf', query: FindingQuery = {}): Promise<void> => {
    let blob: Blob
    try {
      blob = await api.get<unknown, Blob>('/sentinel/findings/export', {
        params: { format, ...compactSentinelQuery(query) },
        responseType: 'blob',
        timeout: 180000,
      })
    } catch (e) {
      throw new Error(await blobErrorMessage(e, '导出失败'))
    }
    const url = window.URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `sentinel-findings-${new Date().toISOString().slice(0, 19).replace(/[T:]/g, '')}.${format}`
    document.body.appendChild(a)
    a.click()
    a.remove()
    window.URL.revokeObjectURL(url)
  },

  /** 流转发现状态（open/confirmed/ignored/resolved）；open→confirmed 时后端自动固化 patch 证据产物 */
  patchFinding: (id: number, status: SentinelFindingStatus) =>
    unwrap(api.patch<unknown, ApiResponse<SentinelFinding>>(`/sentinel/findings/${id}`, { status })),

  findingArtifacts: (findingId: number) =>
    unwrap(api.get<unknown, ApiResponse<SentinelArtifact[]>>(`/sentinel/findings/${findingId}/artifacts`)),

  /** 人工新增产物（粘贴 PoC/模板/报告），后端落 draft 待审 */
  createFindingArtifact: (findingId: number, body: { kind: SentinelArtifactKind; title: string; content: string }) =>
    unwrap(api.post<unknown, ApiResponse<SentinelArtifact>>(`/sentinel/findings/${findingId}/artifacts`, body)),

  /** 模型依据修复 diff 草拟 nuclei 模板：同步调用 30-60s，落 draft，别被全局 30s 超时打断 */
  generateFindingNuclei: (findingId: number) =>
    unwrap(
      api.post<unknown, ApiResponse<SentinelArtifact>>(`/sentinel/findings/${findingId}/generate-nuclei`, null, {
        timeout: 180000,
      }),
    ),

  setArtifactStatus: (id: number, status: SentinelArtifactStatus) =>
    unwrap(api.put<unknown, ApiResponse<SentinelArtifact>>(`/sentinel/artifacts/${id}/status`, { status })),

  /** 产物下载地址（仅 verified 可下载，后端对非 verified 返回 403） */
  artifactDownloadURL: (id: number) => `/api/sentinel/artifacts/${id}/download`,

  /** 文本下载：走 api 实例带 Authorization 拿 blob 再触发浏览器下载（同 reports.download 套路），403 时抛 message */
  downloadArtifact: async (artifact: Pick<SentinelArtifact, 'id' | 'title'>): Promise<void> => {
    let blob: Blob
    try {
      blob = await api.get<unknown, Blob>(`/sentinel/artifacts/${artifact.id}/download`, {
        responseType: 'blob',
      })
    } catch (e) {
      throw new Error(await blobErrorMessage(e, '仅 verified 产物可下载'))
    }
    const url = window.URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = artifactFilename(artifact.title, artifact.id)
    document.body.appendChild(a)
    a.click()
    a.remove()
    window.URL.revokeObjectURL(url)
  },

  /** 发布 verified 的 nuclei 模板到 PoC 库，返回模板 id；重复发布后端 400 */
  publishArtifact: (id: number) =>
    unwrap(api.post<unknown, ApiResponse<{ template_id: number }>>(`/sentinel/artifacts/${id}/publish`)),

  /** 高危发现统计（高危漏洞工作台卡片） */
  findingsSummary: () =>
    unwrap(api.get<unknown, ApiResponse<FindingsSummary>>('/sentinel/findings/summary')),

  /** 一条发现的靶场验证状态（结论 + 时间线）；执行中可轮询（10s 足够） */
  pocVerifyStatus: (findingId: number) =>
    unwrap(
      api.get<unknown, ApiResponse<PocVerifyStatus>>(`/sentinel/findings/${findingId}/poc-verify`),
    ),

  /** 把发现排入靶场验证队列（worker 在 pocsmith，串行执行）；force 忽略已有结论重跑 */
  verifyPoc: (findingId: number, force = false) =>
    unwrap(
      api.post<unknown, ApiResponse<{ queued: boolean }>>(`/sentinel/findings/${findingId}/poc-verify`, {
        force,
      }),
    ),

  runs: (params: { run_type?: string; limit?: number } = {}) =>
    unwrap(api.get<unknown, ApiResponse<SentinelRun[]>>('/sentinel/runs', { params })),

  runEvents: (id: number, afterSeq = 0, limit = 100) =>
    unwrap(
      api.get<unknown, ApiResponse<SentinelRunEvent[]>>(`/sentinel/runs/${id}/events`, {
        params: { after_seq: afterSeq, limit },
      }),
    ),

  /** 技能目录（仅启用项）：对话页下拉、信号归类用。没有默认技能，也不再提供设置默认的接口 */
  skills: () =>
    unwrap(api.get<unknown, ApiResponse<SentinelSkillCatalog>>('/sentinel/skills')),

  /** 一次模型对话：返回回答 + 与前端渲染层一致的事件序列 */
  chat: (body: { messages: { role: string; content: string }[]; skill_id?: string }) =>
    unwrap(api.post<unknown, ApiResponse<SentinelChatReply>>('/sentinel/chat', body, {
      // 模型推理可能几十秒，别被全局超时打断
      timeout: 180000,
    })),

  // ---------------------------------------------------------------- 仓级 AI 审计

  /** 会话分页列表 */
  auditSessions: (params: { repo_id?: string; status?: string; page?: number; page_size?: number } = {}) =>
    paged(
      api.get<unknown, SentinelPagedRaw<SentinelAuditSession>>('/sentinel/audit/sessions', {
        params: compactSentinelQuery(params),
      }),
    ),

  /** 会话详情＋链路计数 */
  auditSession: (id: number) =>
    unwrap(
      api.get<unknown, ApiResponse<{ session: SentinelAuditSession; counts: SentinelAuditCounts }>>(
        `/sentinel/audit/sessions/${id}`,
      ),
    ),

  /** 会话单元列表（分页） */
  auditSessionUnits: (id: number, page = 1, pageSize = 100) =>
    paged(
      api.get<unknown, SentinelPagedRaw<SentinelAuditUnit>>(`/sentinel/audit/sessions/${id}/units`, {
        params: { page, page_size: pageSize },
      }),
    ),

  /** 会话链路列表（分页＋筛选） */
  auditSessionChains: (
    id: number,
    params: { unit_id?: number; status?: string; verdict?: string; confirmation?: string; page?: number; page_size?: number } = {},
  ) =>
    paged(
      api.get<unknown, SentinelPagedRaw<SentinelAuditChain>>(`/sentinel/audit/sessions/${id}/chains`, {
        params: compactSentinelQuery(params),
      }),
    ),

  /** 会话事件流（after_seq 续传；last_seq 供下次游标） */
  auditSessionEvents: (id: number, afterSeq = 0) =>
    unwrap(
      api.get<unknown, ApiResponse<{ items: SentinelAuditEvent[]; last_seq: number }>>(
        `/sentinel/audit/sessions/${id}/events`,
        { params: afterSeq > 0 ? { after_seq: afterSeq } : undefined },
      ),
    ),

  /** 创建审计会话并入队计划 */
  createAuditSession: (body: SentinelAuditCreatePayload) =>
    unwrap(api.post<unknown, ApiResponse<SentinelAuditSession>>('/sentinel/audit/sessions', body)),

  /** 人工批准（可带编辑后的计划 JSON） */
  approveAuditSession: (id: number, plan: unknown) =>
    unwrap(api.post<unknown, ApiResponse<SentinelAuditSession>>(`/sentinel/audit/sessions/${id}/approve`, { plan })),

  /** 暂停 / 恢复 / 取消 */
  auditSessionAction: (id: number, action: 'pause' | 'resume' | 'cancel') =>
    unwrap(api.post<unknown, ApiResponse<SentinelAuditSession>>(`/sentinel/audit/sessions/${id}/${action}`)),

  /** 手动重跑单链（failed/skipped/completed） */
  requeueAuditChain: (sessionId: number, chainId: number) =>
    unwrap(
      api.post<unknown, ApiResponse<SentinelAuditChain>>(
        `/sentinel/audit/sessions/${sessionId}/chains/${chainId}/requeue`,
      ),
    ),

  /** 第二意见（可选模型覆盖） */
  recheckAuditChain: (sessionId: number, chainId: number, model?: string) =>
    unwrap(
      api.post<unknown, ApiResponse<SentinelAuditChain>>(
        `/sentinel/audit/sessions/${sessionId}/chains/${chainId}/recheck`,
        model ? { model } : {},
      ),
    ),

  /** 仓库文件树（blob 列表；truncated 表示还有更多） */
  repoTree: (repoId: string, sha: string, path?: string, limit = 2000) =>
    unwrap(
      api.get<unknown, ApiResponse<{ items: SentinelTreeEntry[]; truncated: boolean }>>(
        `/sentinel/repos/${repoId}/tree`,
        { params: { sha, path: path || undefined, limit } },
      ),
    ),

  /** 读目标提交里的单个文件（256KiB 截断） */
  repoFile: (repoId: string, sha: string, path: string) =>
    unwrap(
      api.get<unknown, ApiResponse<{ path: string; sha: string; content: string }>>(
        `/sentinel/repos/${repoId}/file`,
        { params: { sha, path } },
      ),
    ),

  /** 某提交的全部判定（多模型比较视图数据源） */
  commitJudgments: (id: number) =>
    unwrap(
      api.get<unknown, ApiResponse<{ items: SentinelJudgment[] }>>(`/sentinel/commits/${id}/judgments`),
    ),

  /** 发现关联的审计链路（后端按 finding_id 反查） */
  findingAuditChains: (findingId: number) =>
    unwrap(
      api.get<unknown, ApiResponse<{ items: SentinelAuditChain[] }>>(
        `/sentinel/findings/${findingId}/audit-chains`,
      ),
    ),

  /** 差分复现（pocsmith 沙箱，串行队列）；此前仅 MCP 可触发，现补 UI 通道 */
  reproFinding: (findingId: number) =>
    unwrap(api.post<unknown, ApiResponse<unknown>>(`/sentinel/findings/${findingId}/repro`)),
}

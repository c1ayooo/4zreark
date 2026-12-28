import api from '@/lib/api'
import type { ApiResponse } from '@/lib/api'

// 资产组详情页聚合读接口（契约 docs/contracts/project-detail.md）：
// GET /projects/:id/collection-overview 头部数字 / 采集进度条 / 巡航摘要一次取齐；
// GET /projects/:id/ports 「端口」页签的按 (port, scheme) 聚合。全部只读，既有接口形状不变。

/** 头部一行五个数字 */
export interface CollectionOverviewCounts {
  /** 本组站点数 */
  sites: number
  /** 站点按 host 去重数（与资产搜索 kind=domain 的 total 同口径） */
  domains: number
  /** site_endpoints 经站点归属本组的行数 */
  endpoints: number
  /** 漏洞经 task_id → tasks.project_id 关联本组的行数 */
  vulns: number
  /** 发现候选 pending ＋ 企业域名候选 candidate */
  pending: number
}

export type CollectionStageKey = 'enterprise' | 'icp' | 'engine' | 'domain'
/** 四态：进行中 / 最近一次失败 / 有成功记录 / 从未跑过 */
export type CollectionStageStatus = 'running' | 'error' | 'done' | 'idle'

/** 进度条上的一个阶段 */
export interface CollectionStage {
  key: CollectionStageKey
  label: string
  status: CollectionStageStatus
  /** 「已发现」计数，口径随阶段不同（实体数 / 备案数 / 候选数 / 站点去重 host 数） */
  found: number
  running_jobs: number
  /** 失败原因或进行中任务的当前模块名，无则空串 */
  detail: string
  updated_at: string | null
}

/** 进度条「子域」阶段列出的任务摘要（不带目标） */
export interface CollectionTaskRow {
  id: string
  name: string
  type: string
  status: string
  progress: number
  current_module: string
  created_at: string
  started_at: string | null
}

/** 巡航摘要：只有节奏与状态，没有 targets / config / digital；编辑前仍走 GET /cruises/:id 取全量 */
export interface CollectionCruiseSummary {
  id: string
  name: string
  status: 'enabled' | 'disabled' | 'running' | string
  cron_expr: string
  /** 中文 cron 摘要（后端 service.CronScheduleLabel），陌生表达式原样返回 */
  schedule_label: string
  kind: string
  task_type: string
  target_source: string
  last_run_at: string | null
  next_run_at: string | null
  last_status: string
  last_task_id: string
}

export interface CollectionOverview {
  project_id: number
  counts: CollectionOverviewCounts
  /** 固定四项、固定顺序；各自独立判定，不表示串行依赖 */
  stages: CollectionStage[]
  /** 本组最近 5 条任务 */
  tasks: CollectionTaskRow[]
  /** 本组全部巡航（巡航与资产组一对多） */
  cruises: CollectionCruiseSummary[]
  /** 任一阶段进行中；前端据此决定是否每 5 秒轮询 */
  running: boolean
}

/** 「端口」页签一行 */
export interface ProjectPortRow {
  port: number
  scheme: string
  hosts: number
  sites: number
  last_seen: string | null
}

export interface ProjectPortPage {
  items: ProjectPortRow[]
  total: number
  page: number
  pageSize: number
}

/** 后端 utils.SuccessWithPagination 的形状：data 为数组，分页字段在顶层 */
interface PagedResponse<T> extends ApiResponse<T[]> {
  total: number
  page: number
  size: number
}

export const collectionOverviewApi = {
  overview: (projectId: number) =>
    api.get<unknown, ApiResponse<CollectionOverview>>(`/projects/${projectId}/collection-overview`),
  /** q＝端口号前缀（纯数字）；page_size 默认 20、上限 100 */
  ports: async (
    projectId: number,
    params: { q?: string; page?: number; pageSize?: number } = {},
  ): Promise<ProjectPortPage> => {
    const r = await api.get<unknown, PagedResponse<ProjectPortRow>>(`/projects/${projectId}/ports`, {
      params: {
        q: params.q || undefined,
        page: params.page,
        page_size: params.pageSize,
      },
    })
    return {
      items: r.data ?? [],
      total: r.total ?? 0,
      page: r.page ?? 1,
      pageSize: r.size ?? 20,
    }
  },
}

import api, { ApiResponse, PaginationParams, PaginatedResponse } from '@/lib/api'

// Backend paginated response format
interface BackendPaginatedResponse<T> {
  code: number
  message: string
  data: T[]
  total: number
  page: number
  size: number
  next_cursor?: string
  has_more?: boolean
}

// Helper to transform backend task to frontend format
const transformTask = (task: Record<string, unknown>): Task => {
  const config = task.config as Record<string, unknown> || {}
  const resultStats = task.result_stats as Record<string, unknown> || {}
  const progressDetails = task.progress_details as Record<string, unknown> || undefined
  
  return {
    id: task.id as string,
    projectId: task.project_id as number | undefined,
    name: task.name as string,
    type: task.type as string,
    status: (task.status as Task['status']) || 'pending',
    progress: (task.progress as number) || 0,
    progressDetails: progressDetails as ProgressDetails | undefined,
    config: {
      ...(config as TaskConfig),
      scanTypes: (config.scan_types as string[]) || [],
      scan_types: (config.scan_types as string[]) || [],
      port_scan_mode: config.port_scan_mode as string,
      portRange: config.port_range as string,
      timeout: config.timeout as number,
      concurrent: config.concurrent as number,
      enabledPlugins: config.enabled_plugins as string[],
      pocIds: config.poc_ids as string[],
      customParams: config.custom_params as Record<string, unknown>,
      rate_per_sec: config.rate_per_sec as number,
      target_delay_ms: config.target_delay_ms as number,
      subdomain_dict_id: config.subdomain_dict_id as string,
      dir_dict_id: config.dir_dict_id as string,
      subdomain_wordlist: config.subdomain_wordlist as string[],
      dir_wordlist: config.dir_wordlist as string[],
      subdomain_permute: config.subdomain_permute as boolean | undefined,
      subdomain_artifacts: config.subdomain_artifacts as boolean | undefined,
    },
    targets: (task.targets as string[]) || [],
    targetType: task.target_type as string,
    nodeId: task.node_id as string,
    planId: task.plan_id as string | undefined,
    parentId: task.parent_id as string | undefined,
    stage: task.stage as string | undefined,
    collectionMode: task.collection_mode as string | undefined,
    scheduledAt: task.scheduled_at as string,
    startedAt: task.started_at as string,
    completedAt: task.completed_at as string,
    results: {
      totalAssets: resultStats.total_targets as number || 0,
      scannedAssets: resultStats.scanned_targets as number || 0,
      vulnerabilities: resultStats.vulnerabilities_found as number || 0,
      duration: resultStats.duration as number || 0,
    },
    error: task.last_error as string,
    createdBy: task.created_by as string,
    createdAt: task.created_at as string,
    updatedAt: task.updated_at as string,
  }
}

export interface Task {
  id: string
  /** 资产归属项目（projects.id）；0/undefined = 未归属，扫描结果不入资产域 */
  projectId?: number
  name: string
  type: string
  status: 'pending' | 'running' | 'paused' | 'completed' | 'failed' | 'cancelled'
  progress: number
  progressDetails?: ProgressDetails  // 详细进度信息
  config: TaskConfig
  targets: string[]      // 扫描目标列表
  targetType?: string    // 目标类型
  nodeId?: string
  /** 信息收集计划：父任务/阶段子任务通过 plan_id + stage 关联 */
  planId?: string
  parentId?: string
  stage?: string
  collectionMode?: string
  scheduledAt?: string
  startedAt?: string
  completedAt?: string
  results?: TaskResult
  error?: string
  createdBy: string
  createdAt: string
  updatedAt: string
}

// 进度详情
export interface ProgressDetails {
  current_module?: string      // 当前执行的模块
  elapsed_time?: string        // 已用时间
  estimated_time_left?: string // 预计剩余时间
  total_results?: number       // 总结果数
  /** 最后一次模块活动时间；前端据此显示“疑似卡住” */
  last_activity_at?: string
  modules?: Record<string, ModuleProgress>  // 各模块进度
}

// 模块进度
export interface ModuleProgress {
  status: string      // pending, running, completed, failed
  /** 失败原因（仅 failed 态有值；service/pipeline FailModule 写入） */
  error?: string
  progress: number    // 0-100
  total: number       // 总条目数
  processed: number   // 已处理条目数
  output: number      // 输出条目数
}

export interface TaskConfig {
  scan_types?: string[]  // 后端使用 snake_case
  scanTypes?: string[]   // 兼容旧代码
  port_scan_mode?: string // quick, full, top1000, custom
  portRange?: string
  timeout?: number
  concurrent?: number
  enabledPlugins?: string[]
  pocIds?: string[]
  customParams?: Record<string, unknown>
  // 第三方 API 配置
  use_thirdparty?: boolean
  thirdparty_sources?: string[]
  fofa_key?: string
  hunter_key?: string
  quake_key?: string
  // 任务级字典（dictionaries.id）；空 = 使用内置词表
  subdomain_dict_id?: string
  dir_dict_id?: string
  // master 派单前物化的词表（节点侧直接消费）
  subdomain_wordlist?: string[]
  dir_wordlist?: string[]
  // 子域增强开关（nil = 默认开启）
  subdomain_permute?: boolean
  subdomain_artifacts?: boolean
  // 扫描节奏（除漏洞扫描外全模块生效）
  rate_per_sec?: number
  target_delay_ms?: number
  // 跳过 CDN（models.TaskConfig.SkipCDN）：undefined = 未配置（沿用执行器
  // 默认跳过）；false = 不跳过，探测直达 CDN 边缘节点，请求量与误报放大，
  // 策略页深度全量档确认后才写（UI-DESIGN §6.6）
  skip_cdn?: boolean
  // 爬虫保护：每站页数 / 深度上限（留空用引擎默认 100 页 / 3 层）
  max_pages?: number
  max_depth?: number
  // 信息收集执行模式：auto 由后端按环境判定，full 单链，staged 分阶段；
  // 空串/off 表示关闭信息收集预设，按勾选模块执行。
  collection_mode?: string
  // 任务级 UA 会话种子（master 物化下发；前端只做兼容透传）
  ua_seed?: string
}

export interface TaskResult {
  totalAssets: number
  scannedAssets: number
  vulnerabilities: number
  duration: number
}

export interface TaskLog {
  id: string
  taskId: string
  level: 'info' | 'warn' | 'error' | 'debug'
  message: string
  timestamp: string
}

// 任务统计（GET /tasks/stats，repo.StatusCounts 按 status 聚合）。
// paused / cancelled 只出现在 by_status 里，前端统一从 by_status 读。
export interface TaskStats {
  total: number
  running: number
  completed: number
  failed: number
  pending: number
  by_status: Record<string, number>
}

export interface TaskTemplate {
  id: string
  name: string
  description?: string
  type: string
  config: TaskConfig
  is_public?: boolean
  created_at?: string
  updated_at?: string
}

export interface TaskTemplateInput {
  name: string
  description?: string
  type: string
  config: TaskConfig
  is_public?: boolean
}

export interface TaskThrottleValues {
  rate_per_sec: number
  module_concurrency: number
  target_delay_ms: number
  host_concurrency: number
  tool_process_limit: number
  tool_threads: number
  fingerprint_concurrency: number
  fingerprint_delay_ms: number
}

export type TaskThrottleOverride = Partial<TaskThrottleValues>

export interface TaskThrottleStatus {
  task_id: string
  effective: TaskThrottleValues
  overrides: TaskThrottleOverride | null
  budget: {
    max_processes: number
    max_threads: number
    processes: number
    threads: number
  }
  auto: {
    enabled: boolean
    supported: boolean
    scale_percent: number
    load_1: number
    load_factor: number
    memory_pressure: number
    memory_total_mb: number
    memory_available_mb: number
    cores: number
    tasks: number
    reason: string
    last_change?: string
  }
}

export const taskApi = {
  // Tasks
  getTasks: async (params?: PaginationParams & {
    status?: string
    type?: string
    projectId?: number
    cursor?: string
  }): Promise<PaginatedResponse<Task>> => {
    const backendParams = {
      page: params?.page,
      page_size: params?.pageSize,
      cursor: params?.cursor,
      status: params?.status,
      type: params?.type,
      project_id: params?.projectId,
    }
    const response: BackendPaginatedResponse<Record<string, unknown>> = await api.get('/tasks', { params: backendParams })
    return {
      code: response.code,
      message: response.message,
      data: {
        list: (response.data || []).map(transformTask),
        total: response.total || 0,
        page: response.page || 1,
        pageSize: response.size || 10,
        nextCursor: response.next_cursor || '',
        hasMore: response.has_more || false,
      }
    }
  },

  getTask: async (id: string): Promise<ApiResponse<Task>> => {
    const response: ApiResponse<Record<string, unknown>> = await api.get(`/tasks/${id}`)
    return {
      code: response.code,
      message: response.message,
      data: transformTask(response.data),
    }
  },

  getTaskThrottle: (id: string): Promise<ApiResponse<TaskThrottleStatus>> =>
    api.get(`/tasks/${id}/throttle`),

  setTaskThrottle: (id: string, override: TaskThrottleOverride): Promise<ApiResponse<TaskThrottleStatus>> =>
    api.put(`/tasks/${id}/throttle`, override),

  // 指标卡数据源（UI-DESIGN §6.9）：按状态聚合的任务计数
  getStats: (): Promise<ApiResponse<TaskStats>> => api.get('/tasks/stats'),

  createTask: (data: {
    name: string
    projectId?: number
    type: string
    targets: string[]      // 目标列表 (IP, domain, URL等)
    targetType: string     // 目标类型: ip, domain, url, mixed
    config: TaskConfig
    description?: string
    scheduledAt?: string
    tags?: string[]
    nodeId?: string
    /** 任务出口（代理池行 id）：端口扫描 / 目录扫描 / 爬虫经该 SOCKS5 出口出网；缺省跟随三域策略 */
    egressId?: number
  }): Promise<ApiResponse<Task>> => {
    // Map frontend fields to backend expected fields (snake_case for backend)
    const backendConfig: Record<string, unknown> = {
      scan_types: data.config.scanTypes || data.config.scan_types,
      port_scan_mode: data.config.port_scan_mode,
      port_range: data.config.portRange,
      timeout: data.config.timeout,
      threads: data.config.concurrent,         // 前端 concurrent -> 后端 threads
      poc_ids: data.config.pocIds,
      enabled_plugins: data.config.enabledPlugins,
      custom_params: data.config.customParams,
      // 第三方 API 配置
      use_thirdparty: data.config.use_thirdparty,
      thirdparty_sources: data.config.thirdparty_sources,
      fofa_key: data.config.fofa_key,
      hunter_key: data.config.hunter_key,
      quake_key: data.config.quake_key,
      // 信息收集执行模式与节奏/爬虫保护/任务级字典。
      // 这些都是创建页表单字段：此前白名单没带，后端永远收不到，
      // 「执行模式」下拉与扫描节奏在界面上选了等于没选。
      collection_mode: data.config.collection_mode,
      rate_per_sec: data.config.rate_per_sec,
      target_delay_ms: data.config.target_delay_ms,
      max_pages: data.config.max_pages,
      max_depth: data.config.max_depth,
      subdomain_dict_id: data.config.subdomain_dict_id,
      dir_dict_id: data.config.dir_dict_id,
    }
    
    const payload = {
      name: data.name,
      project_id: data.projectId,
      type: data.type,
      targets: data.targets,
      target_type: data.targetType,
      config: backendConfig,
      description: data.description,
      tags: data.tags,
      node_id: data.nodeId,
      // 只是引用；出口 URL 含凭据，由服务端随派发指令下发，绝不进任务配置
      ...(data.egressId ? { egress_id: data.egressId } : {}),
    }
    return api.post('/tasks', payload)
  },

  updateTask: (id: string, data: Partial<Task>): Promise<ApiResponse<Task>> =>
    api.put(`/tasks/${id}`, data),

  deleteTask: (id: string): Promise<ApiResponse<null>> =>
    api.delete(`/tasks/${id}`),

  // Task Actions
  startTask: (id: string): Promise<ApiResponse<Task>> =>
    api.post(`/tasks/${id}/start`),

  pauseTask: (id: string): Promise<ApiResponse<Task>> =>
    api.post(`/tasks/${id}/pause`),

  resumeTask: (id: string): Promise<ApiResponse<Task>> =>
    api.post(`/tasks/${id}/resume`),

  cancelTask: (id: string): Promise<ApiResponse<Task>> =>
    api.post(`/tasks/${id}/cancel`),

  retryTask: (id: string): Promise<ApiResponse<Task>> =>
    api.post(`/tasks/${id}/retry`),

  // 重新扫描任务（默认继续未完成部分，fromScratch=true 则从头开始）
  rescanTask: (id: string, fromScratch: boolean = false): Promise<ApiResponse<Task>> =>
    api.post(`/tasks/${id}/rescan`, { from_scratch: fromScratch }),

  // 批量操作（POST /tasks/batch）：逐项复用单任务语义，单项失败不中断其余项；
  // 前端批量条据此保留失败行。上限 100（service.TaskBatchMaxIDs）。
  batchTasks: (
    action: 'pause' | 'cancel' | 'delete' | 'retry',
    ids: string[]
  ): Promise<ApiResponse<{ results: { id: string; ok: boolean; error?: string }[]; ok: number; failed: number }>> =>
    api.post('/tasks/batch', { action, ids }),

  // Task Logs
  getTaskLogs: async (taskId: string, params?: PaginationParams): Promise<PaginatedResponse<TaskLog>> => {
    const backendParams = {
      page: params?.page,
      page_size: params?.pageSize,
    }
    const response: BackendPaginatedResponse<Record<string, unknown>> = await api.get(`/tasks/${taskId}/logs`, { params: backendParams })
    return {
      code: response.code,
      message: response.message,
      data: {
        list: (response.data || []).map((log): TaskLog => ({
          id: log.id as string,
          taskId: log.task_id as string,
          level: log.level as TaskLog['level'],
          message: log.message as string,
          timestamp: log.timestamp as string || log.created_at as string,
        })),
        total: response.total || 0,
        page: response.page || 1,
        pageSize: response.size || 10,
        nextCursor: response.next_cursor || '',
        hasMore: response.has_more || false,
      }
    }
  },

}

// 任务贡献的资产（按 raw_records.task_id 反查归并站点）——任务详情「本任务资产」页签。
export interface TaskAsset {
  id: number
  host: string
  port: number
  protocol: string
  http_status: number
  title: string
  technology_stack: string[]
  state: string
  first_seen: string
  last_seen: string
  endpoints: number
  task_hits: number
}

export const taskAssetApi = {
  list: (
    taskId: string,
    params?: { page?: number; pageSize?: number; q?: string }
  ): Promise<ApiResponse<{ list: TaskAsset[]; total: number; page: number; pageSize: number }>> =>
    api.get(`/tasks/${taskId}/assets`, {
      params: {
        page: params?.page || 1,
        page_size: params?.pageSize || 20,
        q: params?.q || undefined,
      },
    }),
}

// 任务模板：预设「扫什么 + 扫多快」，创建任务时可直接套用。
export const templateApi = {
  list: (): Promise<ApiResponse<TaskTemplate[]>> => api.get('/tasks/templates'),

  create: (data: TaskTemplateInput): Promise<ApiResponse<{ id: string }>> =>
    api.post('/tasks/templates', data),

  update: (id: string, data: TaskTemplateInput): Promise<ApiResponse<null>> =>
    api.put(`/tasks/templates/${id}`, data),

  remove: (id: string): Promise<ApiResponse<null>> =>
    api.delete(`/tasks/templates/${id}`),

  createTask: (data: {
    template_id: string
    project_id: number
    name: string
    targets: string[]
    target_type: string
    /** 可选：只保留模板里的这些模块（必须是模板模块集的子集）；不传＝原样拷贝模板配置 */
    scan_types?: string[]
  }): Promise<ApiResponse<{ id: string }>> => api.post('/tasks/from-template', data),
}

// ---- 任务全维度导出（P2 多维导出，后端 api/export_handler.go）----
// GET /api/exports/tasks/:id.xlsx：概览/站点/子域/IP/服务/证书/文件泄露/WIH/漏洞 九表工作簿，
// 无查询参数；业务错误约定 HTTP 200 + code≠0（数据层错误 code 1007）。

export const taskExportApi = {
  /** xlsx 导出地址（axios baseURL 已含 /api）；24 位十六进制 ID，.xlsx 后缀由后端剥掉校验 */
  url: (taskId: string) => `/exports/tasks/${encodeURIComponent(taskId)}.xlsx`,

  /**
   * 任务全维度工作簿下载：走 api 实例带 Authorization 拿 blob 再触发保存，
   * 避免浏览器直接打开 JSON 错误页（同 sentinel / reports 导出套路）。
   * 业务错误是 HTTP 200 + code≠0，responseType:'blob' 时拦截器认不出 JSON 体，
   * 借 xlsx 的 zip 魔数（PK）区分：非 PK 开头按错误体解析后抛 message。
   */
  exportXlsx: async (taskId: string): Promise<void> => {
    const blob = await api.get<unknown, Blob>(taskExportApi.url(taskId), { responseType: 'blob' })
    const head = await blob.slice(0, 2).text()
    if (head !== 'PK') {
      let message = '导出失败'
      try {
        const body = JSON.parse(await blob.text()) as { message?: string }
        if (body.message) message = body.message
      } catch {
        // 非 JSON 错误体（空响应等），走默认文案
      }
      throw new Error(message)
    }
    // 文件名与后端 Content-Disposition 同形：task-<id>-<时间戳>.xlsx
    const ts = new Date().toISOString().slice(0, 19).replace(/[T:]/g, '')
    const a = document.createElement('a')
    a.href = window.URL.createObjectURL(blob)
    a.download = `task-${taskId}-${ts}.xlsx`
    a.click()
    window.URL.revokeObjectURL(a.href)
  },
}

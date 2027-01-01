import api, { ApiResponse } from '@/lib/api'

// 任务状态
export type TaskStatus = 'pending' | 'processing' | 'completed' | 'failed' | 'deadletter'

// 任务
export interface QueueTask {
  id: string
  type: string
  payload: Record<string, unknown>
  status: TaskStatus
  priority: number
  retries: number
  maxRetries: number
  error?: string
  result?: Record<string, unknown>
  createdAt: string
  startedAt?: string
  completedAt?: string
}

// 队列统计（GET /api/queue/stats）。现役作业都在 River，口径见
// service/queue_stats.go：totalProcessed = completed + failed，为 0 时成功率无意义。
export interface QueueStats {
  /** 还没开跑的作业：等待领取 ＋ 延迟未到期 ＋ 待重试 */
  pending: number
  /** 其中延迟未到期的明细 */
  scheduled?: number
  processing: number
  completed: number
  /** 非成功终态：重试耗尽 ＋ 人工取消 */
  failed: number
  /** 最近 24 小时完成数 */
  recentCompleted?: number
  /** 最近 24 小时失败终态数 */
  recentFailed?: number
  /** 重试耗尽的作业，死信页签按它计数 */
  deadletter: number
  totalProcessed: number
  /** 已完成作业的平均耗时（毫秒），无样本为 0 */
  averageProcessTime: number
  /** 执行中的作业数 / 当前生效的并发预算总量（未装配时为 0） */
  workersActive: number
  workersTotal: number
}

// 任务类型
export interface TaskType {
  id: string
  name: string
  description: string
  defaultPriority: number
  maxRetries: number
}

export interface WorkerInfo {
  id: string
  status: 'idle' | 'busy'
  currentTask?: string
  processedCount: number
  startedAt: string
}

// 队列并发热调（GET/PUT /api/queue/capacity）。读登录即可，写仅 admin；
// 管理器未装配（非 master/all 进程）时 GET 返回 403 中文错误。
export interface QueueCapacityView {
  queue: string
  label: string
  /** 当前生效并发 */
  current: number
  /** 排空中待生效的增量（>0 表示有后台换容量在途） */
  pending: number
  /** 请求下限（intel 聚合为 6，其余 1） */
  min: number
  /** 请求上限（单进程硬上限） */
  max: number
  /** River 队列是否处于换容量排水 / 等空窗 */
  paused: boolean
}

export interface QueueBudgetView {
  /** 代入当前期望值后的预算总额 */
  total: number
  /** pgxpool 连接池上限 */
  max_conns: number
}

export interface QueueCapacityStatus {
  queues: QueueCapacityView[]
  budget: QueueBudgetView
}

export interface QueueCapacityApplyResult {
  /** key 为队列名：applied=本次接受的容量（含排水待生效），current=当前已生效 */
  queues: Record<string, { applied: number; current: number }>
  /** 被钳制 / 在跑作业 / 未启用等中文说明 */
  notes: string[]
  budget: QueueBudgetView
}

// 辅助函数：处理队列不可用的情况
const handleQueueError = <T>(error: unknown, defaultValue: T): ApiResponse<T> => {
  console.warn('Queue API not available (Redis not configured):', error)
  return {
    code: 0,
    message: 'Queue service not available',
    data: defaultValue,
  }
}

export const queueApi = {
  // 获取队列统计
  getStats: async (): Promise<ApiResponse<QueueStats>> => {
    try {
      return await api.get('/queue/stats')
    } catch (err) {
      return handleQueueError(err, {
        pending: 0,
        processing: 0,
        completed: 0,
        failed: 0,
        deadletter: 0,
        totalProcessed: 0,
        averageProcessTime: 0,
        workersActive: 0,
        workersTotal: 0,
      })
    }
  },

  // 获取任务类型
  getTaskTypes: async (): Promise<ApiResponse<TaskType[]>> => {
    try {
      return await api.get('/queue/types')
    } catch (err) {
      return handleQueueError(err, [])
    }
  },

  // 获取待处理任务
  getPendingTasks: async (params?: { page?: number; pageSize?: number; type?: string }): Promise<ApiResponse<{ list: QueueTask[]; total: number }>> => {
    try {
      return await api.get('/queue/tasks/pending', { params })
    } catch (err) {
      return handleQueueError(err, { list: [], total: 0 })
    }
  },

  // 获取处理中任务
  getRiverJobs: async (state?: string, limit = 200): Promise<ApiResponse<RiverJobSnapshot[]>> => {
    try {
      return await api.get('/queue/tasks/river', { params: { ...(state ? { state } : {}), limit } })
    } catch (err) {
      return handleQueueError(err, [])
    }
  },

  getProcessingTasks: async (): Promise<ApiResponse<QueueTask[]>> => {
    try {
      return await api.get('/queue/tasks/processing')
    } catch (err) {
      return handleQueueError(err, [])
    }
  },

  // 获取死信队列任务
  getDeadLetterTasks: async (params?: { page?: number; pageSize?: number }): Promise<ApiResponse<{ list: QueueTask[]; total: number }>> => {
    try {
      return await api.get('/queue/tasks/deadletter', { params })
    } catch (err) {
      return handleQueueError(err, { list: [], total: 0 })
    }
  },

  // 重试死信任务
  retryDeadLetterTask: (id: string): Promise<ApiResponse<null>> =>
    api.post(`/queue/tasks/deadletter/${id}/retry`),

  // 清空死信队列
  clearDeadLetter: (): Promise<ApiResponse<null>> =>
    api.delete('/queue/tasks/deadletter'),

  // 获取Worker状态
  getWorkerStatus: async (): Promise<ApiResponse<{ active: number; total: number; workers: WorkerInfo[] }>> => {
    try {
      return await api.get('/queue/workers')
    } catch (err) {
      return handleQueueError(err, { active: 0, total: 0, workers: [] })
    }
  },

  // 队列并发热调状态。不吞错误：管理器未装配的 403 要在页面上如实展示
  getCapacity: (): Promise<ApiResponse<QueueCapacityStatus>> => api.get('/queue/capacity'),

  // 应用队列容量请求；返回生效值（可能被连接池预算钳制）与中文说明
  setCapacity: (queues: Record<string, number>): Promise<ApiResponse<QueueCapacityApplyResult>> =>
    api.put('/queue/capacity', { queues }),
}

// River 作业快照（跨所有 River 队列，含哨兵/情报/发布等）
export interface RiverJobSnapshot {
  id: number
  queue: string
  kind: string
  state: string
  attempt: number
  max_attempt: number
  error?: string
  created_at: string
  scheduled_at?: string
  attempted_at?: string
  finalized_at?: string
}

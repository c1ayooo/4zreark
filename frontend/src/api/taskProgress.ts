import api from '@/lib/api'
import type { ApiResponse } from '@/lib/api'

/** 进度矩阵单个阶段单元格的状态推导结果（不伪造时间/不把未执行当失败）。 */
export type MatrixCellStatus = 'done' | 'running' | 'skipped' | 'pending' | 'failed'

export interface TaskProgressStage {
  id: string
  label: string
  group?: string
}

export interface TaskProgressCell {
  status: MatrixCellStatus | string
  count?: number
  started_at?: string
  finished_at?: string
  last_seen_at?: string
  detail?: string
}

export interface TaskProgressTarget {
  target: string
  stages: Record<string, TaskProgressCell>
}

/** 目标 × 阶段 的进度矩阵：一眼看出每个目标卡在哪个阶段。 */
export interface TaskProgressMatrixData {
  task_id: string
  task_status?: string
  generated_at?: string
  stages: TaskProgressStage[]
  targets: TaskProgressTarget[]
  truncated?: boolean
}

export const taskProgressApi = {
  get: (taskId: string) =>
    api.get<unknown, ApiResponse<TaskProgressMatrixData>>(
      `/tasks/${encodeURIComponent(taskId)}/progress-matrix`
    ),
}

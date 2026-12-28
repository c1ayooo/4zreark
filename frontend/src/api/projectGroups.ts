import api, { ApiResponse } from '@/lib/api'

/**
 * 集团层（ARL-Next asset_group → project_groups，契约 §4/§8）：
 * 只归集不授权——所有资产查询仍带 project_id，跨项目聚合走显式 group_id。
 * 界面术语「集团」；表名 / 路由 / 代码标识符保持 project_groups。
 *
 * 权限与 /projects 对齐：读 project:read、写 project:write、删 project:delete；
 * 前端不做权限码判断（用户态只有角色），越权由后端拒绝并返回中文错误。
 * workspace_id 后端取 query 参数，空值回退零 oid 默认工作区；现有前端不分工作区，统一不传。
 */
export interface ProjectGroup {
  id: number
  workspace_id: string
  name: string
  description: string
  /** 旗下项目数，查询侧统计（repo/project_group_repo.go），不落库 */
  project_count: number
  created_at: string
  updated_at: string
}

export interface ProjectGroupInput {
  name: string
  description?: string
}

/**
 * 集团列表的分页包与常见 { data: { list } } 不同：data 直接是数组，
 * total/page/size 与 code/message 同级（utils/response.go PagedResponse）。
 */
export interface ProjectGroupPage {
  code: number
  message: string
  data: ProjectGroup[]
  total: number
  page: number
  size: number
}

/** POST /:id/assign 的 data：assigned＝成功改派数，failed＝失败的项目 ID（不存在/跨工作区） */
export interface ProjectGroupAssignResult {
  assigned: number
  failed: number[]
}

export const projectGroupApi = {
  /** 集团列表（分页，带旗下项目计数）。workspace_id 空走默认工作区；page_size 后端钳到 ≤100 */
  list: (params: { workspace_id?: string; page?: number; page_size?: number } = {}) =>
    api.get<unknown, ProjectGroupPage>('/project-groups', { params }),
  /** 同工作区同名拒绝：业务码 1005「同名集团已存在：<名>」 */
  create: (body: ProjectGroupInput) =>
    api.post<unknown, ApiResponse<ProjectGroup>>('/project-groups', body),
  update: (id: number, body: ProjectGroupInput) =>
    api.put<unknown, ApiResponse<ProjectGroup>>(`/project-groups/${id}`, body),
  /** 非空集团后端拒绝删除（400「集团下仍有项目（共 N 个），请先解绑或改派后再删除」），前端透出后端文案 */
  remove: (id: number) => api.delete<unknown, ApiResponse<null>>(`/project-groups/${id}`),
  /** 批量改派项目到集团（≤200 个，去重）；部分失败不整批报错，failed 逐条回显 */
  assign: (id: number, projectIds: number[]) =>
    api.post<unknown, ApiResponse<ProjectGroupAssignResult>>(`/project-groups/${id}/assign`, {
      project_ids: projectIds,
    }),
}

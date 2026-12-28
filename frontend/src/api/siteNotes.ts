import api, { ApiResponse } from '@/lib/api'

// 站点笔记：站点详情页的协作时间线（UI-DESIGN §6.14）。项目共享数据——
// 所有登录角色可读可发；改/删限本人或管理员（服务层判定，越权 403）。
export interface SiteNote {
  id: number
  site_id: number
  /** 发表时的用户名快照：用户改名后历史署名不变（空值显示 system） */
  user_id: string
  author_name: string
  content: string
  created_at: string
  updated_at: string
}

// 站点笔记 API（对应 api/site_note_handler.go，路由注册见 RegisterSiteCollabRoutes）。
export const siteNotesApi = {
  /** 站点全部笔记，按时间正序 */
  list: (siteId: number): Promise<ApiResponse<{ items: SiteNote[]; total: number }>> =>
    api.get(`/sites/${siteId}/notes`),

  /** 发表笔记（≤2000 字，服务层校验） */
  create: (siteId: number, content: string): Promise<ApiResponse<SiteNote>> =>
    api.post(`/sites/${siteId}/notes`, { content }),

  /** 改笔记（本人或管理员），返回更新后的行 */
  update: (noteId: number, content: string): Promise<ApiResponse<SiteNote>> =>
    api.put(`/site-notes/${noteId}`, { content }),

  /** 删笔记（本人或管理员） */
  remove: (noteId: number): Promise<ApiResponse<{ id: number }>> =>
    api.delete(`/site-notes/${noteId}`),
}

// 手动截图响应体（service.ScreenshotOutcome）：sha256 供立即拼接预览。
export interface SiteScreenshotOutcome {
  site_id: number
  sha256: string
  size_bytes: number
  url: string
  captured_at: string
}

// 站点截图：拍摄是主动触达目标的能力，走 asset:write（operator+）；
// 图片读取在登录态内（UI-DESIGN §9.10，不放公开组）。
export const siteScreenshotApi = {
  /** 手动截图一张（同步执行，内部上限 30s） */
  capture: (siteId: number): Promise<ApiResponse<SiteScreenshotOutcome>> =>
    api.post(`/sites/${siteId}/screenshot`),

  /**
   * 按内容哈希取回 PNG。图片带不了 Authorization 头，走授权请求取 blob，
   * 由调用方 objectURL 展示（UI-DESIGN §9.10：不暴露可直开的图片 URL）。
   */
  image: (sha256: string): Promise<Blob> =>
    api.get<unknown, Blob>(`/site-screenshots/${sha256}`, { responseType: 'blob' }),
}

// 站点截图开关（app_settings assets.screenshot.enabled，默认关）：
// 流水线钩子与手动截图共用；读登录即可，写仅 admin（UI-DESIGN §6.15）。
export interface ScreenshotSettings {
  enabled: boolean
}

export const screenshotSettingsApi = {
  get: (): Promise<ApiResponse<ScreenshotSettings>> =>
    api.get('/site-screenshots/settings'),

  /** 开启/关闭（仅 admin），返回修改后的生效值 */
  update: (enabled: boolean): Promise<ApiResponse<ScreenshotSettings>> =>
    api.put('/site-screenshots/settings', { enabled }),
}

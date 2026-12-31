import api from '@/lib/api'

// 结果类型
export type ResultType = 
  | 'domain' 
  | 'subdomain' 
  | 'takeover' 
  | 'app' 
  | 'miniapp' 
  | 'url' 
  | 'crawler' 
  | 'vhost'
  | 'sensitive' 
  | 'fileleak'
  | 'dirscan' 
  | 'vuln' 
  | 'monitor' 
  | 'port'
  | 'service'
  | 'exposure'
  | 'clue'
  | 'site_verdict'
  | 'topology'

// 通用结果接口
export interface ScanResult {
  id: string
  taskId: string
  type: ResultType
  data: Record<string, unknown>
  tags: string[]
  project: string
  source: string
  createdAt: string
  updatedAt: string
}

// 子域名结果
export interface SubdomainResult {
  id: string
  subdomain: string
  domain: string
  url?: string
  ips: string[]
  cdn: boolean
  cdnName?: string
  cdnProvider?: string
  title: string
  statusCode: number
  webServer: string
  technologies?: string[]
  fingerprint: string[]
  isAlive: boolean
  tags: string[]
  project: string
  createdAt: string
}

// 子域名接管结果
export interface TakeoverResult {
  id: string
  subdomain: string
  cname: string
  provider: string
  vulnerable: boolean
  severity: string
  description: string
  evidence: string
  tags: string[]
  project: string
  createdAt: string
}

// URL结果
export interface URLResult {
  id: string
  url: string
  method: string
  statusCode: number
  contentType: string
  title: string
  length: number
  fingerprint: string[]
  isApi: boolean
  tags: string[]
  project: string
  createdAt: string
}

// 敏感信息结果
export interface SensitiveResult {
  id: string
  url: string
  type: string
  value: string
  context: string
  location: string
  severity: string
  tags: string[]
  project: string
  createdAt: string
}

// 目录扫描结果
export interface DirScanResult {
  id: string
  url: string
  path: string
  statusCode: number
  contentType: string
  length: number
  redirect?: string
  isBackup: boolean
  isConfig: boolean
  tags: string[]
  project: string
  createdAt: string
}

// 结果统计
export interface ResultStats {
  domain: number
  subdomain: number
  takeover: number
  app: number
  miniapp: number
  url: number
  crawler: number
  sensitive: number
  dirscan: number
  vuln: number
  monitor: number
  port: number
  service: number
  exposure?: number
  clue?: number
  site_verdict?: number
  /** 派生统计键：source:wih / source:js_env_host / source:js_auth_hint / has:dev_findings */
  [key: string]: number | undefined
}

// 后端响应格式
interface BackendResponse<T> {
  code: number
  message: string
  data: T
  total?: number
  page?: number
  size?: number
}

// 转换函数：将后端 snake_case 转为前端 camelCase
function transformResult(item: Record<string, unknown>): Record<string, unknown> {
  // 后端已经扁平化了数据，直接使用 item 本身
  // 如果有 data 字段（旧格式），则合并
  const dataObj = (item.data as Record<string, unknown>) || {}
  const mergedItem = { ...item, ...dataObj }
  // 后端列表接口已把 data 的键扁平化到顶层，原始行里不再有 data 字段。
  // 自定义结果表（暴露面/存量线索/站点判定/JS 线索/二开特征）需要读取
  // finding、kind、hint_kind、dev_findings 等不在旧白名单里的字段，
  // 因此把原始扁平行保留为 data，避免这些列在页面上显示为空。
  const rawData: Record<string, unknown> =
    mergedItem.data && typeof mergedItem.data === 'object' ? (mergedItem.data as Record<string, unknown>) : item
  
  return {
    id: mergedItem.id || mergedItem._id,
    taskId: mergedItem.task_id,
    type: mergedItem.type,
    data: rawData,
    tags: mergedItem.tags || [],
    project: mergedItem.project || '',
    source: mergedItem.source || '',
    createdAt: mergedItem.created_at || mergedItem.createdAt,
    updatedAt: mergedItem.updated_at || mergedItem.updatedAt,
    // 合并扁平化的字段
    ...transformDataFields(mergedItem),
  }
}

function transformDataFields(data: Record<string, unknown>): Record<string, unknown> {
  const result: Record<string, unknown> = {}
  
  // 直接映射的字段
  const directFields = [
    'domain', 'icp', 'company', 'url', 'path', 
    'title', 'value', 'context', 'location', 'severity',
    'cname', 'provider', 'evidence', 'description', 'service',
    'state', 'port', 'host', 'target', 'name', 'version',
    'category', 'confidence', 'vuln_id', 'matched_at', 'type',
    'pattern', 'matches', 'banner'
  ]
  
  for (const field of directFields) {
    if (data[field] !== undefined) {
      result[field] = data[field]
    }
  }
  
  // host 映射为 ip (端口扫描用)
  if (data.host !== undefined) {
    result.ip = data.host
  }
  
  // 子域名处理：优先使用 full_domain，其次使用 subdomain，再次使用 domain
  if (data.full_domain !== undefined) {
    result.subdomain = data.full_domain
    result.fullDomain = data.full_domain
  } else if (data.subdomain !== undefined && data.subdomain !== '') {
    result.subdomain = data.subdomain
    result.fullDomain = data.subdomain
  } else if (data.domain !== undefined && data.domain !== '') {
    // domain 字段作为子域名（兼容旧数据）
    result.subdomain = data.domain
    result.fullDomain = data.domain
  }
  
  // IP 处理：如果是单个 ip 字符串，转换为 ips 数组
  if (data.ip !== undefined && typeof data.ip === 'string' && data.ip !== '') {
    result.ips = [data.ip]
    result.ip = data.ip
  }
  if (data.ips !== undefined) {
    result.ips = data.ips
  }
  
  // snake_case 到 camelCase 的映射（同时保留原始字段）
  if (data.icp_type !== undefined) result.icpType = data.icp_type
  if (data.status_code !== undefined) {
    result.statusCode = data.status_code
    result.status_code = data.status_code  // 保留 snake_case
  }
  if (data.http_status !== undefined) {
    result.statusCode = data.http_status
    result.status_code = data.http_status
  }
  if (data.content_type !== undefined) result.contentType = data.content_type
  if (data.web_server !== undefined) {
    result.webServer = data.web_server
    result.server = data.web_server  // 前端用 server
  }
  if (data.server !== undefined) {
    result.server = data.server
    result.webServer = data.server
  }
  if (data.cdn_provider !== undefined) result.cdnProvider = data.cdn_provider
  if (data.cdn_name !== undefined) result.cdnName = data.cdn_name
  if (data.is_alive !== undefined) result.isAlive = data.is_alive
  if (data.is_backup !== undefined) result.isBackup = data.is_backup
  if (data.is_config !== undefined) result.isConfig = data.is_config
  if (data.is_api !== undefined) result.isApi = data.is_api
  
  // 数组字段
  if (data.fingerprint !== undefined) {
    result.fingerprint = data.fingerprint
    result.fingerprints = data.fingerprint  // 前端用 fingerprints
  }
  if (data.fingerprints !== undefined) {
    result.fingerprints = data.fingerprints
    result.fingerprint = data.fingerprints
  }
  if (data.technologies !== undefined) result.technologies = data.technologies
  
  // 布尔字段
  if (data.cdn !== undefined) result.cdn = data.cdn
  if (data.alive !== undefined) {
    result.alive = data.alive
    // 如果 alive 但没有状态码，显示为存活
    if (data.alive && !result.statusCode) {
      result.statusCode = data.http_status || 0
    }
  }
  if (data.vulnerable !== undefined) result.vulnerable = data.vulnerable
  
  // 数字字段
  if (data.length !== undefined) result.length = data.length
  if (data.size !== undefined) result.size = data.size
  if (data.status !== undefined) result.status = data.status
  
  return result
}

export const resultApi = {
  // 获取任务扫描结果
  getTaskResults: async (
    taskId: string, 
    params?: { 
      type?: ResultType
      page?: number
      pageSize?: number
      search?: string
      statusCode?: number  // 状态码筛选
      /** 按结果来源筛选（逗号分隔多个，例如 js_env_host,js_auth_hint） */
      source?: string
      /** 仅保留 data 中该键为非空数组的结果（例如 dev_findings） */
      has?: string
    }
  ) => {
    // 注意：api 拦截器已经返回 response.data，所以这里 response 就是后端返回的 JSON
    const response = await api.get<BackendResponse<Record<string, unknown>[]>>(
      `/tasks/${taskId}/results`, 
      { 
        params: {
          type: params?.type,
          page: params?.page || 1,
          size: params?.pageSize || 20,
          search: params?.search,
          status_code: params?.statusCode || undefined,
          source: params?.source || undefined,
          has: params?.has || undefined,
        }
      }
    ) as unknown as BackendResponse<Record<string, unknown>[]>
    
    return {
      code: response.code,
      message: response.message,
      data: {
        list: (response.data || []).map(transformResult),
        total: response.total || 0,
        page: response.page || 1,
        pageSize: response.size || 20,
      }
    }
  },

  // 获取结果统计
  getResultStats: async (taskId: string) => {
    const response = await api.get<BackendResponse<Record<string, number>>>(
      `/tasks/${taskId}/results/stats`
    ) as unknown as BackendResponse<Record<string, number>>
    return response
  },

  // 获取子域名结果
  getSubdomainResults: async (
    taskId: string,
    params?: { page?: number; pageSize?: number; search?: string }
  ) => {
    const response = await api.get<BackendResponse<Record<string, unknown>[]>>(
      `/tasks/${taskId}/results/subdomains`,
      {
        params: {
          page: params?.page || 1,
          size: params?.pageSize || 20,
          search: params?.search,
        }
      }
    ) as unknown as BackendResponse<Record<string, unknown>[]>
    
    return {
      code: response.code,
      message: response.message,
      data: {
        list: (response.data || []).map(transformResult) as unknown as SubdomainResult[],
        total: response.total || 0,
        page: response.page || 1,
        pageSize: response.size || 20,
      }
    }
  },

  // 获取端口结果（按 IP 聚合）
  getPortResults: async (
    taskId: string,
    params?: { page?: number; pageSize?: number; search?: string }
  ) => {
    const response = await api.get<BackendResponse<Record<string, unknown>[]>>(
      `/tasks/${taskId}/results/ports`,
      {
        params: {
          page: params?.page || 1,
          size: params?.pageSize || 20,
          search: params?.search,
        }
      }
    ) as unknown as BackendResponse<Record<string, unknown>[]>
    
    return {
      code: response.code,
      message: response.message,
      data: {
        list: response.data || [],
        total: response.total || 0,
        page: response.page || 1,
        pageSize: response.size || 20,
      }
    }
  },

  // 导出结果
  exportResults: async (taskId: string, type?: ResultType) => {
    const response = await api.get<BackendResponse<Record<string, unknown>[]>>(
      `/tasks/${taskId}/results/export`,
      { params: { type } }
    ) as unknown as BackendResponse<Record<string, unknown>[]>
    return response.data
  },

  // 更新标签
  updateTags: async (resultId: string, tags: string[]) => {
    const response = await api.put<BackendResponse<null>>(
      `/results/${resultId}/tags`,
      { tags }
    ) as unknown as BackendResponse<null>
    return response
  },

  // 添加标签
  addTag: async (resultId: string, tag: string) => {
    const response = await api.post<BackendResponse<null>>(
      `/results/${resultId}/tags`,
      { tag }
    ) as unknown as BackendResponse<null>
    return response
  },

  // 移除标签
  removeTag: async (resultId: string, tag: string) => {
    const response = await api.delete<BackendResponse<null>>(
      `/results/${resultId}/tags`,
      { params: { tag } }
    ) as unknown as BackendResponse<null>
    return response
  },

  // 批量删除
  batchDelete: async (ids: string[]) => {
    const response = await api.post<BackendResponse<null>>(
      '/results/batch-delete',
      { ids }
    ) as unknown as BackendResponse<null>
    return response
  },
}

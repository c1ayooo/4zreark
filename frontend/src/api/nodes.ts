import api, { ApiResponse, PaginationParams, PaginatedResponse } from '@/lib/api'

// Backend paginated response format
interface BackendPaginatedResponse<T> {
  code: number
  message: string
  data: T[]
  total: number
  page: number
  size: number
}

// Transform backend node to frontend format
const transformNode = (n: Record<string, unknown>): ScannerNode => {
  const systemInfo = (n.system_info as Record<string, unknown>) || {}
  const rawProfile = (n.scan_profile as Record<string, unknown>) || null
  return {
    id: n.id as string,
    nodeId: (n.node_id as string) || '',
    name: n.name as string,
    hostname: (n.name as string) || '',
    description: (n.description as string) || '',
    ipAddress: (n.ip as string) || '',
    port: (n.port as number) || 0,
    status: n.status as ScannerNode['status'],
    type: (n.type as ScannerNode['type']) || 'worker',
    isLocal: n.is_local === true,
    capabilities: (n.capabilities as string[]) || [],
    tags: (n.tags as string[]) || [],
    maxConcurrency: (n.max_tasks as number) || 0,
    currentTasks: (n.current_tasks as number) || 0,
    cpuUsage: Number(systemInfo.cpu_usage) || 0,
    memoryUsage: Number(systemInfo.memory_usage) || 0,
    cpuCores: Number(systemInfo.cpu_cores) || 0,
    os: (systemInfo.os as string) || '',
    arch: (systemInfo.arch as string) || '',
    memoryTotal: Number(systemInfo.memory_total) || 0,
    memoryAvailable: Number(systemInfo.memory_available) || 0,
    load1: Number(systemInfo.load1) || 0,
    load5: Number(systemInfo.load5) || 0,
    load15: Number(systemInfo.load15) || 0,
    scanProfile: rawProfile && rawProfile.tier
      ? {
          tier: String(rawProfile.tier),
          ratePerSec: Number(rawProfile.rate_per_sec) || 0,
          targetDelayMs: Number(rawProfile.target_delay_ms) || 0,
          moduleConcurrency: Number(rawProfile.module_concurrency) || 0,
          hostConcurrency: Number(rawProfile.host_concurrency) || 0,
          toolProcessLimit: Number(rawProfile.tool_process_limit) || 0,
          toolThreads: Number(rawProfile.tool_threads) || 0,
          fingerprintConcurrency: Number(rawProfile.fingerprint_concurrency) || 0,
          fingerprintDelayMs: Number(rawProfile.fingerprint_delay_ms) || 0,
          portMode: String(rawProfile.port_mode || ''),
          reason: String(rawProfile.reason || ''),
        }
      : undefined,
    version: (n.version as string) || 'dev',
    lastHeartbeat: (n.last_heartbeat as string) || '',
    registeredAt: (n.created_at as string) || '',
  }
}

// Transform backend plugin to frontend format
const transformPlugin = (p: Record<string, unknown>): Plugin => ({
  id: p.id as string,
  name: p.name as string,
  type: p.type as string,
  version: p.version as string,
  description: p.description as string,
  author: p.author as string,
  enabled: p.enabled as boolean,
  config: p.config as Record<string, unknown>,
  capabilities: (p.capabilities as string[]) || [],
  createdAt: p.created_at as string,
  updatedAt: p.updated_at as string,
})

export interface ScannerNode {
  id: string
  nodeId: string
  name: string
  hostname: string
  description: string
  ipAddress: string
  port: number
  status: 'online' | 'offline' | 'busy' | 'disabled' | 'error'
  /** proxy = 代理型出口节点（目标机只跑 rem，不执行扫描，永不接任务） */
  type: 'master' | 'worker' | 'general' | 'special' | 'internal' | 'local' | 'proxy'
  /** 平台控制面进程自己注册的本机节点（节点页据此显示「本机」标记） */
  isLocal: boolean
  capabilities: string[]
  tags: string[]
  maxConcurrency: number
  currentTasks: number
  cpuUsage: number
  memoryUsage: number
  /** 节点上报的硬件画像（用于解释自适应扫描力度） */
  cpuCores: number
  os: string
  arch: string
  memoryTotal: number
  memoryAvailable: number
  load1: number
  load5: number
  load15: number
  /** 服务端按 硬件/负载/并发槽位 推导出的自适应扫描画像 */
  scanProfile?: NodeScanProfile
  version: string
  lastHeartbeat: string
  registeredAt: string
}

export interface NodeScanProfile {
  tier: string
  ratePerSec: number
  targetDelayMs: number
  moduleConcurrency: number
  hostConcurrency: number
  toolProcessLimit: number
  toolThreads: number
  fingerprintConcurrency: number
  fingerprintDelayMs: number
  portMode: string
  reason: string
}

export interface NodeUpdateInput {
  name?: string
  description?: string
  max_tasks?: number
  tags?: string[]
  status?: ScannerNode['status']
}

export interface EnrollNodeInput {
  name: string
  description?: string
  max_tasks: number
  capabilities?: string[]
  tags?: string[]
}

export interface EnrollNodeResult {
  node_id: string
  id: string
  token: string
}

export interface DeployNodeInput {
  host: string
  port: number
  os: 'linux' | 'windows'
  username: string
  password?: string
  private_key?: string
  key_passphrase?: string
  name: string
  max_tasks: number
  capabilities: string[]
  tags: string[]
  platform_url: string
  proxy?: string
  dir: string
  reverse_tunnel?: boolean
  relay_port?: number
  tunnel_port?: number
  platform_port?: number
  /** 节点类型：worker 执行型（默认）｜proxy 代理型（目标机只跑 rem，平台侧起 SOCKS5 出口） */
  kind?: 'worker' | 'proxy'
  /** 代理型：本机 SOCKS5 出口端口，留空自动分配 */
  socks_port?: number
}

export interface DeployNodeResult {
  node_id: string
  name: string
  host: string
  os: string
  install_dir: string
  output: string
  kind?: 'worker' | 'proxy'
  /** 代理型接入的出口信息（凭据只有掩码；隧道密钥与 LINK 永不回传） */
  tunnel?: {
    backend: string
    mode: string
    id: number
    relay_host: string
    relay_port: number
    socks_port: number
    socks_username?: string
    proxy_node?: { id: number; type: string; host: string; port: number }
  }
}

/** 出口型隧道的运行状态（不含任何凭据）。 */
export interface EgressTunnelStatus {
  running: boolean
  pid?: number
  probe?: { ok: boolean; at: string; detail?: string }
  restored?: boolean
  /** 持久化的链接已失效，需重新接入 */
  stale?: boolean
  note?: string
}

/** 代理型出口节点的隧道记录（掩码视图）。 */
export interface EgressTunnel {
  id: number
  node_id: string
  node_name: string
  mode: string
  target_host: string
  relay_port: number
  local_port: number
  /** 掩码（形如 e***）；明文永不回传 */
  socks_username: string
  has_socks_password: boolean
  has_link: boolean
  proxy_node_id?: number
  proxy_node?: import('@/api/proxyPool').ProxyNode | null
  status: EgressTunnelStatus
  last_probe_at?: string | null
  created_at: string
  updated_at: string
}

export interface DefaultNodeResult {
  node_id: string
  node: ScannerNode | null
}

export interface Plugin {
  id: string
  name: string
  type: string
  version: string
  description?: string
  author?: string
  enabled: boolean
  config?: Record<string, unknown>
  capabilities: string[]
  createdAt: string
  updatedAt: string
}

export interface NodeStats {
  total: number
  online: number
  offline: number
  busy: number
  disabled: number
  averageCpu: number
  averageMemory: number
}

export const nodeApi = {
  // Nodes
  getNodes: async (params?: PaginationParams & {
    status?: string
    type?: string
  }): Promise<PaginatedResponse<ScannerNode>> => {
    const backendParams = {
      page: params?.page,
      page_size: params?.pageSize,
      status: params?.status,
      type: params?.type,
    }
    const response: BackendPaginatedResponse<Record<string, unknown>> = await api.get('/nodes', { params: backendParams })
    return {
      code: response.code,
      message: response.message,
      data: {
        list: (response.data || []).map(transformNode),
        total: response.total || 0,
        page: response.page || 1,
        pageSize: response.size || 10,
      }
    }
  },

  getNode: async (id: string): Promise<ApiResponse<ScannerNode>> => {
    const response: ApiResponse<Record<string, unknown>> = await api.get(`/nodes/${id}`)
    return {
      code: response.code,
      message: response.message,
      data: transformNode(response.data),
    }
  },

  updateNode: (id: string, data: NodeUpdateInput): Promise<ApiResponse<ScannerNode>> =>
    api.put(`/nodes/${id}`, data),

  enrollNode: (data: EnrollNodeInput): Promise<ApiResponse<EnrollNodeResult>> =>
    api.post('/nodes/enroll', data),

  deployNode: (data: DeployNodeInput): Promise<ApiResponse<DeployNodeResult>> =>
    api.post('/nodes/deploy', data, { timeout: 180000 }),

  rotateNodeToken: (id: string): Promise<ApiResponse<{ token: string }>> =>
    api.post(`/nodes/${id}/token`),

  revokeNodeToken: (id: string): Promise<ApiResponse<null>> =>
    api.delete(`/nodes/${id}/token`),

  deleteNode: (id: string): Promise<ApiResponse<null>> =>
    api.delete(`/nodes/${id}`),

  getNodeStats: async (): Promise<ApiResponse<NodeStats>> => {
    const response: ApiResponse<Record<string, unknown>> = await api.get('/nodes/stats')
    const d = response.data || {}
    return {
      ...response,
      data: {
        total: Number(d.total) || 0,
        online: Number(d.online) || 0,
        offline: Number(d.offline) || 0,
        busy: Number(d.busy) || 0,
        disabled: Number(d.disabled) || 0,
        averageCpu: Number(d.average_cpu) || 0,
        averageMemory: Number(d.average_memory) || 0,
      },
    }
  },

  // 默认扫描节点：任务没显式指定节点时走它
  getDefaultNode: async (): Promise<ApiResponse<DefaultNodeResult>> => {
    const response: ApiResponse<Record<string, unknown>> = await api.get('/nodes/default')
    const d = response.data || {}
    return {
      ...response,
      data: {
        node_id: (d.node_id as string) || '',
        node: d.node ? transformNode(d.node as Record<string, unknown>) : null,
      },
    }
  },

  setDefaultNode: (nodeId: string): Promise<ApiResponse<{ node_id: string }>> =>
    api.put('/nodes/default', { node_id: nodeId }),

  // 代理型出口节点（c 代理型节点）：出口列表 / 立即探测 / 删除（删除会停隧道并删掉代理型节点）
  getEgressTunnels: async (): Promise<ApiResponse<{ list: EgressTunnel[]; total: number }>> => {
    const response: ApiResponse<{ list: Record<string, unknown>[]; total: number }> =
      await api.get('/nodes/egress')
    const d = response.data || { list: [], total: 0 }
    return {
      ...response,
      data: {
        list: (d.list || []).map((t) => ({
          id: t.id as number,
          node_id: t.node_id as string,
          node_name: t.node_name as string,
          mode: t.mode as string,
          target_host: t.target_host as string,
          relay_port: t.relay_port as number,
          local_port: t.local_port as number,
          socks_username: t.socks_username as string,
          has_socks_password: t.has_socks_password as boolean,
          has_link: t.has_link as boolean,
          proxy_node_id: t.proxy_node_id as number | undefined,
          proxy_node: (t.proxy_node as EgressTunnel['proxy_node']) ?? null,
          status: (t.status as EgressTunnelStatus) ?? { running: false },
          last_probe_at: t.last_probe_at as string | null | undefined,
          created_at: t.created_at as string,
          updated_at: t.updated_at as string,
        })),
        total: d.total || 0,
      },
    }
  },
  probeEgressTunnel: (id: number): Promise<ApiResponse<{ id: number; running: boolean; ok: boolean; detail?: string; at: string }>> =>
    api.post(`/nodes/egress/${id}/probe`),
  deleteEgressTunnel: (id: number): Promise<ApiResponse<null>> =>
    api.delete(`/nodes/egress/${id}`),

  // Plugins
  getPlugins: async (params?: PaginationParams & {
    type?: string
    enabled?: boolean
  }): Promise<PaginatedResponse<Plugin>> => {
    const backendParams = {
      page: params?.page,
      page_size: params?.pageSize,
      type: params?.type,
      enabled: params?.enabled,
    }
    const response: BackendPaginatedResponse<Record<string, unknown>> = await api.get('/plugins', { params: backendParams })
    return {
      code: response.code,
      message: response.message,
      data: {
        list: (response.data || []).map(transformPlugin),
        total: response.total || 0,
        page: response.page || 1,
        pageSize: response.size || 10,
      }
    }
  },

  getPlugin: async (id: string): Promise<ApiResponse<Plugin>> => {
    const response: ApiResponse<Record<string, unknown>> = await api.get(`/plugins/${id}`)
    return {
      code: response.code,
      message: response.message,
      data: transformPlugin(response.data),
    }
  },

  createPlugin: (data: Partial<Plugin>): Promise<ApiResponse<Plugin>> =>
    api.post('/plugins', data),

  updatePlugin: (id: string, data: Partial<Plugin>): Promise<ApiResponse<Plugin>> =>
    api.put(`/plugins/${id}`, data),

  deletePlugin: (id: string): Promise<ApiResponse<null>> =>
    api.delete(`/plugins/${id}`),

  togglePlugin: (id: string, enabled: boolean): Promise<ApiResponse<Plugin>> =>
    api.put(`/plugins/${id}/toggle`, { enabled }),

  uploadPlugin: (file: File): Promise<ApiResponse<Plugin>> => {
    const formData = new FormData()
    formData.append('file', file)
    return api.post('/plugins/upload', formData, {
      headers: { 'Content-Type': 'multipart/form-data' }
    })
  },
}

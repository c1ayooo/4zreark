import api, { ApiResponse } from '@/lib/api'

/**
 * 代理节点池与三域出口策略（P4 出口分域）。
 *
 * 凭据红线（AGENTS.md 硬规则 6）：服务端落库走 secretbox 信封加密，所有响应
 * 只含掩码与布尔位——username 形如 u***（密钥轮换导致解密失败时显示 ***），
 * 密码只有 has_password 布尔位；密文与明文永不出现。本文件的类型如实标注
 * 这一口径，没有任何字段承载「读取明文凭据」的语义。
 *
 * 写入三态（仅更新时）：body 里 username / password 缺省（undefined，序列化
 * 后不出现在 JSON）= 不变；空串 = 清除；非空 = 覆盖（服务端重新加密）。
 * 创建时缺省 = 匿名节点。
 */

/** 节点协议白名单，与后端 nodeTypes（service/proxy_pool_service.go）一致。 */
export type ProxyNodeType = 'http' | 'https' | 'socks5'

/** 三业务域，与 outbound.Domains()（internal/outbound/policy.go）一致。 */
export type ProxyDomain = 'scan' | 'osint' | 'intel'

/** 域出口模式：'' = 未配置（回落存量模块级代理），见 DomainPolicy。 */
export type ProxyPolicyMode = '' | 'direct' | 'node' | 'rotate'

/** 单域出口策略（node / rotate 时 node_ids 必填且须为存在的节点）。 */
export interface ProxyNodePolicy {
  mode: ProxyPolicyMode
  node_ids: number[]
}

/** 三域策略存储结构（app_settings network.proxy.policies）。 */
export interface ProxyPolicyConfig {
  scan: ProxyNodePolicy
  osint: ProxyNodePolicy
  intel: ProxyNodePolicy
  /** 每行一条：域名后缀 / IP / CIDR，命中的目标绕过代理直连。 */
  bypass_no_proxy: string[]
}

/** 单节点探活结论（best-effort：出口 IP 回显失败不影响可达性结论，
 *  失败原因见 error / exit_ip_note，服务端不冒充精确值）。 */
export interface ProxyProbeResult {
  ok: boolean
  /** TCP 直拨建连延迟 */
  tcp_ms: number
  /** 经代理的回显往返总延迟 */
  latency_ms: number
  status?: number
  exit_ip?: string
  exit_ip_source?: string
  exit_ip_note?: string
  error?: string
  probed_at: string
}

/**
 * 节点掩码视图（列表 / 创建 / 更新的响应）。
 * username 是掩码（u***），不是原文；密码只有 has_password 布尔位。
 */
export interface ProxyNode {
  id: number
  name: string
  type: ProxyNodeType
  host: string
  port: number
  /** 掩码（形如 u***）；明文永不回传 */
  username: string
  /** 是否已设置密码（布尔位，无任何内容） */
  has_password: boolean
  region: string
  remark: string
  enabled: boolean
  last_probe_at: string | null
  last_probe_result?: ProxyProbeResult | null
  created_at: string
  updated_at: string
  /** 来源：manual 手工录入｜tunnel 代理型节点的隧道出口（地址与凭据由隧道维护，只绑 127.0.0.1） */
  source: ProxyNodeSource
  /** source=tunnel 时指向的隧道记录 id */
  tunnel_id?: number
}

/** 代理池行的来源，与后端 proxy_nodes.source 一致。 */
export type ProxyNodeSource = 'manual' | 'tunnel'

/** 策略页节点轻量清单（把 node_ids 翻成名字用）。 */
export interface ProxyNodeBrief {
  id: number
  name: string
  type: ProxyNodeType
  host: string
  port: number
  enabled: boolean
  source: ProxyNodeSource
}

/** GET/PUT /network/proxy/policies 的载荷。未配置时 policies 为全空结构。 */
export interface ProxyPoliciesPayload {
  policies: ProxyPolicyConfig
  nodes: ProxyNodeBrief[]
  domains: ProxyDomain[]
}

/** 批量探活的每节点摘要（明细已落各节点的 last_probe_result）。 */
export interface ProxyNodeProbeSummary {
  id: number
  name: string
  ok: boolean
  latency_ms: number
  error?: string
}

/** 创建节点入参。username / password 缺省 = 匿名节点。 */
export interface ProxyNodeCreateInput {
  name: string
  type: ProxyNodeType
  host: string
  port: number
  username?: string
  password?: string
  region?: string
  remark?: string
  enabled?: boolean
}

/**
 * 更新节点入参：username / password 走指针三态——缺省（undefined）= 不变、
 * 空串 = 清除、非空 = 覆盖。前端拿不到旧凭据（响应只有掩码），以缺省语义
 * 实现「不回显也能改其他字段」。
 */
export type ProxyNodeUpdateInput = ProxyNodeCreateInput

export interface ProxyNodeListParams {
  page?: number
  page_size?: number
  workspace_id?: string
}

/** utils.SuccessWithPagination 的包络：data 为当前页数组，total/page/size 平级。 */
export interface ProxyPagedResponse<T> {
  code: number
  message: string
  data: T[]
  total: number
  page: number
  size: number
}

/** workspace_id 只在多工作区显式传入；空值由后端回退默认工作区。 */
function withWorkspace(params?: object) {
  const clean: Record<string, string> = {}
  for (const [k, v] of Object.entries(params ?? {})) {
    if (typeof v === 'string' && v) clean[k] = v
  }
  return Object.keys(clean).length > 0 ? { params: clean } : undefined
}

export const proxyPoolApi = {
  /** 分页节点列表（掩码视图；last_probe_at / last_probe_result 为最近一次探活）。 */
  listNodes: (params: ProxyNodeListParams = {}): Promise<ProxyPagedResponse<ProxyNode>> =>
    api.get('/network/proxy/nodes', withWorkspace(params)),

  /** 建节点：host 过 SSRF 守卫，同工作区同名 409/1005；未配置 ZRE_SECRET_KEY
   *  且带凭据时 400 拒绝。响应为掩码视图。 */
  createNode: (body: ProxyNodeCreateInput, workspaceId?: string): Promise<ApiResponse<ProxyNode>> =>
    api.post('/network/proxy/nodes', body, withWorkspace({ workspace_id: workspaceId })),

  /** 更新节点：凭据三态见 ProxyNodeUpdateInput。跨工作区 / 不存在 → 404。 */
  updateNode: (
    id: number,
    body: ProxyNodeUpdateInput,
    workspaceId?: string
  ): Promise<ApiResponse<ProxyNode>> =>
    api.put(`/network/proxy/nodes/${id}`, body, withWorkspace({ workspace_id: workspaceId })),

  /** 删节点：策略引用的 id 由出口解析跳过，不连带改策略。 */
  deleteNode: (id: number, workspaceId?: string): Promise<ApiResponse<null>> =>
    api.delete(`/network/proxy/nodes/${id}`, withWorkspace({ workspace_id: workspaceId })),

  /** 探活单节点（结论同时写 last_probe_at / last_probe_result）。 */
  probeNode: (id: number, workspaceId?: string): Promise<ApiResponse<ProxyProbeResult>> =>
    api.post(`/network/proxy/nodes/${id}/probe`, undefined, withWorkspace({ workspace_id: workspaceId })),

  /** 批量探活本工作区全部启用节点（服务端 5 并发，逐节点落库）。 */
  probeAll: (workspaceId?: string): Promise<ApiResponse<ProxyNodeProbeSummary[]>> =>
    api.post('/network/proxy/probe-all', undefined, withWorkspace({ workspace_id: workspaceId })),

  /** 读三域策略与节点清单；未配置返回全空结构（mode 为空串）。 */
  getPolicies: (workspaceId?: string): Promise<ApiResponse<ProxyPoliciesPayload>> =>
    api.get('/network/proxy/policies', withWorkspace({ workspace_id: workspaceId })),

  /** 保存三域策略（mode ∈ '' | direct | node | rotate；node/rotate 须给存在的
   *  节点 id）。保存后出口立即生效，无需重启。 */
  updatePolicies: (body: ProxyPolicyConfig, workspaceId?: string): Promise<ApiResponse<ProxyPoliciesPayload>> =>
    api.put('/network/proxy/policies', body, withWorkspace({ workspace_id: workspaceId })),
}

import { Tag, Tooltip } from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { formatDate } from '@/lib/utils'
import { indexColumn, ResultTable } from './shared'
import type { ResultsTableCtx } from './shared'

// 「继续补」批次新增结果类型的前端视图：
//   exposure（含 UDP / 管控台）、clue（存量线索）、site_verdict（站点抗扫判定）、
//   wih/js_env_host/js_auth_hint（URL 类型的派生视图）、service + dev_findings（二开特征）。
// 这些表都只读 item.data，不依赖后端 transformResult 的字段白名单。

type Row = Record<string, unknown>

function rowData(item: Row): Row {
  const d = item.data
  return d && typeof d === 'object' ? (d as Row) : item
}

function text(v: unknown): string {
  if (v === null || v === undefined) return ''
  if (typeof v === 'string') return v
  if (typeof v === 'number' || typeof v === 'boolean') return String(v)
  try {
    return JSON.stringify(v)
  } catch {
    return String(v)
  }
}

function longCell(v: unknown, max = 120) {
  const s = text(v)
  if (!s) return <span className="text-muted-foreground">-</span>
  if (s.length <= max) return <span className="break-words">{s}</span>
  return (
    <Tooltip title={<span className="break-all">{s}</span>}>
      <span className="break-words">{s.slice(0, max)}…</span>
    </Tooltip>
  )
}

function timeColumn(): ColumnsType<Row>[number] {
  return {
    title: '时间',
    key: 'createdAt',
    width: 160,
    className: 'text-muted-foreground',
    render: (_, item) => (
      <span className="text-xs">{formatDate(item.createdAt as string)}</span>
    ),
  }
}

// ---------- 暴露面（service_identify / exposure_scan；含 UDP 与开发运维管控台） ----------

const exposureServiceLabel: Record<string, string> = {
  snmp: 'SNMP',
  ntp: 'NTP',
  tftp: 'TFTP',
  nbns: 'NetBIOS 名称服务',
  mdns: 'mDNS',
  redis: 'Redis',
  memcached: 'Memcached',
  mongodb: 'MongoDB',
  elasticsearch: 'Elasticsearch',
  docker: 'Docker API',
  kubernetes: 'Kubernetes',
  kubelet: 'Kubelet',
  zookeeper: 'ZooKeeper',
  rabbitmq: 'RabbitMQ',
  mysql: 'MySQL',
  mssql: 'MSSQL',
  oracle: 'Oracle',
  postgres: 'PostgreSQL',
  ftp: 'FTP',
  smb: 'SMB',
  ldap: 'LDAP',
  vnc: 'VNC',
  consul: 'Consul',
  nacos: 'Nacos',
  'nacos-service': 'Nacos 服务列表',
  kibana: 'Kibana',
  solr: 'Solr',
  hadoop: 'Hadoop',
  squid: 'Squid',
  smtp: 'SMTP',
  rmi: 'Java RMI',
  'spring-boot-admin': 'Spring Boot Admin',
  'spring-actuator': 'Spring Actuator',
  'kong-admin': 'Kong Admin API',
  'apisix-admin': 'APISIX Admin API',
  druid: 'Druid 监控台',
  prometheus: 'Prometheus',
  grafana: 'Grafana',
  pprof: 'Go pprof',
  gitlab: 'GitLab',
  jenkins: 'Jenkins',
  yapi: 'YApi',
  eureka: 'Eureka',
  'xxl-job': 'XXL-Job',
  'yarn-rest': 'YARN ResourceManager',
}

function exposureLabel(svc: string): string {
  return exposureServiceLabel[svc.toLowerCase()] || svc || '-'
}

export function ExposureResultsTable({ ctx }: { ctx: ResultsTableCtx }) {
  const columns: ColumnsType<Row> = [
    indexColumn(ctx.page, ctx.pageSize),
    {
      title: '主机',
      key: 'host',
      width: 180,
      render: (_, item) => {
        const d = rowData(item)
        return <span className="font-mono text-xs">{text(d.host) || text(d.target) || '-'}</span>
      },
    },
    {
      title: '端口',
      key: 'port',
      width: 80,
      render: (_, item) => <span className="tabular-nums">{text(rowData(item).port) || '-'}</span>,
    },
    {
      title: '服务',
      key: 'service',
      width: 190,
      render: (_, item) => {
        const svc = text(rowData(item).service)
        return <Tag className="font-mono">{exposureLabel(svc)}</Tag>
      },
    },
    {
      title: '结论',
      key: 'finding',
      width: 380,
      render: (_, item) => longCell(rowData(item).finding ?? rowData(item).detail, 200),
    },
    timeColumn(),
  ]
  return (
    <ResultTable
      ctx={ctx}
      rowKey="id"
      columns={columns}
      scrollX={1200}
      emptyText="暂无暴露面发现（本页签含未授权服务、开发运维管控台与 UDP 只读探测）"
    />
  )
}

// ---------- 存量线索（clue_hunt：历史框架/端点、SaaS、云资产、CDN 回源等） ----------

const clueKindLabel: Record<string, string> = {
  legacy_framework: '历史框架',
  legacy_endpoint: '历史端点',
  saas: 'SaaS 识别',
  cloud_asset: '云资产 CNAME',
  cdn_origin: 'CDN 回源线索',
}

export function ClueResultsTable({ ctx }: { ctx: ResultsTableCtx }) {
  const columns: ColumnsType<Row> = [
    indexColumn(ctx.page, ctx.pageSize),
    {
      title: '线索类型',
      key: 'kind',
      width: 140,
      render: (_, item) => {
        const kind = text(rowData(item).kind)
        return <Tag>{clueKindLabel[kind] || kind || '-'}</Tag>
      },
    },
    {
      title: '线索值',
      key: 'value',
      width: 320,
      render: (_, item) => {
        const d = rowData(item)
        const v = text(d.value) || text(d.domain)
        const url = text(d.source)
        return (
          <div className="flex flex-col">
            <span className="font-mono text-xs break-all">{v || '-'}</span>
            {url && /^https?:\/\//i.test(url) && (
              <a
                className="text-xs text-primary hover:underline break-all"
                href={url}
                target="_blank"
                rel="noreferrer noopener"
              >
                {url}
              </a>
            )}
          </div>
        )
      },
    },
    {
      title: '详情',
      key: 'detail',
      width: 460,
      render: (_, item) => longCell(rowData(item).detail ?? rowData(item).extra, 220),
    },
    timeColumn(),
  ]
  return (
    <ResultTable
      ctx={ctx}
      rowKey="id"
      columns={columns}
      scrollX={1200}
      emptyText="暂无存量线索（非侵入式互联网档案/被动 DNS/SaaS 与云资产比对）"
    />
  )
}

// ---------- 站点抗扫判定（dirscan 模块对 origin 的软 404/403 分类） ----------

const verdictClassLabel: Record<string, string> = {
  normal: '正常可扫',
  unknown: '未知',
  native_404: '原生 404',
  soft_200: '软 200（全 200 同形）',
  soft_redirect: '软跳转',
  uniform_error: '统一错误页',
  uniform_auth: '统一鉴权页',
  uniform_403: '统一 403 硬阻断',
}

const verdictClassColor: Record<string, string> = {
  normal: 'green',
  native_404: 'cyan',
  soft_200: 'orange',
  soft_redirect: 'orange',
  uniform_error: 'volcano',
  uniform_auth: 'gold',
  uniform_403: 'red',
  unknown: 'default',
}

const verdictOwnerLabel: Record<string, string> = {
  cdn_waf: 'CDN / WAF',
  gateway: '网关',
  app_framework: '应用框架',
  web_server: 'Web 服务器',
  access_control: '访问控制',
  unknown: '未知',
}

const verdictLayerLabel: Record<string, string> = {
  soft_404: '应用软 404',
  soft_redirect: '软跳转',
  app_404: '应用原生 404',
  waf: 'WAF 拦截',
  reverse_proxy: '反向代理 / 网关',
  access_control: '访问控制 / Web 服务器',
  app_auth: '应用鉴权',
  gateway_error: '网关错误页',
  uniform_error: '统一错误页',
  none: '无',
}

export function SiteVerdictResultsTable({ ctx }: { ctx: ResultsTableCtx }) {
  const columns: ColumnsType<Row> = [
    indexColumn(ctx.page, ctx.pageSize),
    {
      title: '站点',
      key: 'host',
      width: 200,
      render: (_, item) => {
        const d = rowData(item)
        return (
          <div className="flex flex-col">
            <span className="font-mono text-xs">{text(d.host) || '-'}</span>
            <span className="text-[11px] text-muted-foreground break-all">{text(d.origin)}</span>
          </div>
        )
      },
    },
    {
      title: '抗扫分类',
      key: 'class',
      width: 170,
      render: (_, item) => {
        const c = text(rowData(item).class)
        return <Tag color={verdictClassColor[c] || 'default'}>{verdictClassLabel[c] || c || '-'}</Tag>
      },
    },
    {
      title: '归属',
      key: 'owner',
      width: 120,
      render: (_, item) => {
        const o = text(rowData(item).owner)
        return o ? verdictOwnerLabel[o] || o : <span className="text-muted-foreground">-</span>
      },
    },
    {
      title: '层级',
      key: 'layer',
      width: 170,
      render: (_, item) => {
        const l = text(rowData(item).layer)
        return l ? verdictLayerLabel[l] || l : <span className="text-muted-foreground">-</span>
      },
    },
    {
      title: '状态码',
      key: 'status',
      width: 80,
      render: (_, item) => <span className="tabular-nums">{text(rowData(item).status) || '-'}</span>,
    },
    {
      title: '可扫',
      key: 'scannable',
      width: 70,
      render: (_, item) => {
        const s = rowData(item).scannable
        if (s === undefined) return '-'
        return s ? <Tag color="green">可扫</Tag> : <Tag color="red">跳过</Tag>
      },
    },
    {
      title: '原因',
      key: 'reason',
      width: 360,
      render: (_, item) => longCell(rowData(item).reason, 160),
    },
    {
      title: '探针',
      key: 'probes',
      width: 70,
      render: (_, item) => <span className="tabular-nums">{text(rowData(item).probes) || '-'}</span>,
    },
    timeColumn(),
  ]
  return (
    <ResultTable
      ctx={ctx}
      rowKey="id"
      columns={columns}
      scrollX={1560}
      emptyText="暂无站点判定（目录扫描接入的随机路径探针分类会登记在这里）"
    />
  )
}

// ---------- JS 线索（环境域名 js_env_host + C 端→B 端权限线索 js_auth_hint） ----------

const hintKindLabel: Record<string, string> = {
  env_host: '环境域名',
  role_field: '角色 / 权限字段',
  admin_path: '管理端路径残留',
  admin_host: '管理子域候选',
}

const hintKindColor: Record<string, string> = {
  env_host: 'blue',
  role_field: 'purple',
  admin_path: 'orange',
  admin_host: 'red',
}

export function JsClueResultsTable({ ctx }: { ctx: ResultsTableCtx }) {
  const columns: ColumnsType<Row> = [
    indexColumn(ctx.page, ctx.pageSize),
    {
      title: '线索类型',
      key: 'kind',
      width: 150,
      render: (_, item) => {
        const d = rowData(item)
        const isEnv = text(d.source || item.source) === 'js_env_host' || !text(d.hint_kind)
        const key = isEnv ? 'env_host' : text(d.hint_kind)
        return <Tag color={hintKindColor[key] || 'default'}>{hintKindLabel[key] || key}</Tag>
      },
    },
    {
      title: '线索值',
      key: 'value',
      width: 340,
      render: (_, item) => {
        const d = rowData(item)
        const isEnv = text(d.source || item.source) === 'js_env_host' || !text(d.hint_kind)
        if (isEnv) {
          return (
            <div className="flex flex-col">
              <span className="font-mono text-xs break-all">
                {text(d.origin) || text(d.host) || text(d.url) || '-'}
              </span>
              <span className="text-[11px] text-muted-foreground">
                候选池来源 js_env_host；人工确认后才会进入授权范围
              </span>
            </div>
          )
        }
        return <span className="font-mono text-xs break-all">{text(d.hint_value) || text(d.value) || '-'}</span>
      },
    },
    {
      title: '证据 / 判定',
      key: 'evidence',
      width: 460,
      render: (_, item) => longCell(rowData(item).evidence, 220),
    },
    {
      title: 'JS 文件',
      key: 'url',
      width: 280,
      render: (_, item) => longCell(rowData(item).url, 120),
    },
    timeColumn(),
  ]
  return (
    <ResultTable
      ctx={ctx}
      rowKey="id"
      columns={columns}
      scrollX={1400}
      emptyText="暂无 JS 线索（环境地址、角色/权限字段、管理端路径与管理子域）"
    />
  )
}

// ---------- 二开 / 供应链特征（Web 服务 service + data.dev_findings） ----------

const devKindLabel: Record<string, string> = {
  header: '自定义响应头',
  stack_package: '报错堆栈包名',
  org_domain: '组织根域名',
  error_page: '调试/错误页特征',
  api_envelope: 'API 错误信封字段',
  frontend_marker: '微前端/自研标记',
  frontend_meta: '前端 meta 生成器',
  meta_generator: '前端 meta 生成器',
}

type DevFinding = { kind: string; value: string; evidence?: string }

function findingsOf(item: Row): DevFinding[] {
  const raw = rowData(item).dev_findings
  if (!Array.isArray(raw)) return []
  return raw
    .filter((x) => x && typeof x === 'object')
    .map((x) => {
      const r = x as Row
      return { kind: text(r.kind), value: text(r.value), evidence: text(r.evidence) }
    })
}

export function DevFingerprintResultsTable({ ctx }: { ctx: ResultsTableCtx }) {
  // 一条服务结果可能带多条二开特征：平铺成多行只读视图（不参与行选择）
  const flat: Row[] = []
  for (const item of ctx.results) {
    const d = rowData(item)
    const findings = findingsOf(item)
    if (findings.length === 0) {
      flat.push({ __id: `${text(item.id)}-none`, __host: text(d.host), __url: text(d.url), __finding: null, ...item })
      continue
    }
    findings.forEach((f, i) => {
      flat.push({
        __id: `${text(item.id)}-${i}`,
        __host: text(d.host),
        __url: text(d.url),
        __finding: f,
        __tech: Array.isArray(d.technologies) ? d.technologies : [],
        createdAt: item.createdAt,
      })
    })
  }
  const columns: ColumnsType<Row> = [
    {
      title: '#',
      key: 'idx',
      width: 56,
      className: 'text-muted-foreground',
      render: (_, __, index) => (ctx.page - 1) * ctx.pageSize + index + 1,
    },
    {
      title: '站点',
      key: 'host',
      width: 220,
      render: (_, r) => (
        <div className="flex flex-col">
          <span className="font-mono text-xs break-all">{text(r.__host) || '-'}</span>
          <span className="text-[11px] text-muted-foreground break-all">{text(r.__url)}</span>
        </div>
      ),
    },
    {
      title: '特征类型',
      key: 'kind',
      width: 170,
      render: (_, r) => {
        const f = r.__finding as DevFinding | null
        if (!f) return <span className="text-muted-foreground">未提取到二开特征</span>
        return <Tag>{devKindLabel[f.kind] || f.kind || '-'}</Tag>
      },
    },
    {
      title: '特征值',
      key: 'value',
      width: 320,
      render: (_, r) => {
        const f = r.__finding as DevFinding | null
        if (!f) return '-'
        return <span className="font-mono text-xs break-all">{f.value || '-'}</span>
      },
    },
    {
      title: '证据（已脱敏）',
      key: 'evidence',
      width: 420,
      render: (_, r) => {
        const f = r.__finding as DevFinding | null
        return longCell(f?.evidence, 200)
      },
    },
    timeColumn(),
  ]
  return (
    <ResultTable
      ctx={{ ...ctx, results: flat }}
      rowKey="__id"
      columns={columns}
      scrollX={1300}
      selectable={false}
      emptyText="暂无二开特征（自定义响应头、报错堆栈包名、调试页、API 错误信封、微前端标记）"
    />
  )
}

/**
 * 资产 DSL 搜索帮助：纯数据 + 纯函数（不依赖 React / antd，可单独测试）。
 *
 * 字段、操作符与取值语义逐项对照后端 repo/assets_dsl.go（BuildAssetWhere* / CheckQuery）与
 * repo/assets_query.go（site/record 视图的可见范围与默认过滤）。要点：
 * - 白名单 26 个字段，字段名区分大小写且必须全小写；不在白名单里的 `foo=bar` 不会报错，
 *   而是整段（含 `=` 与引号）被当作裸词全文关键词，所以前端要明确提示未知字段。
 * - 语法：`field op "value"`，值必须是 JSON 风格双引号字符串（支持 `\` 转义）；
 *   操作符只接受 `==`、`!=`、`>=`、`<=`、`=`；`&&` 优先级高于 `||`，支持 `()`。
 * - 顶层裸词 / 裸引号短语等价于 `text="…"`。
 * - 本文件只做「本地即时提示」：语法错误位置与文案镜像后端解析器，最终校验仍以后端
 *   `GET /api/assets/query-check`（assetApi.checkQuery）为准。
 */

export type AssetSearchFieldCategory =
  | 'text'
  | 'number'
  | 'date'
  | 'window'
  | 'flag'
  | 'tag'
  | 'token'
  | 'domain'
  | 'app'
  | 'recordText'

export interface AssetSearchField {
  key: string
  label: string
  category: AssetSearchFieldCategory
  /** 推荐在帮助面板展示、按顺序提示的操作符（后端实际接受全部 5 种，见 describeOperator）。 */
  operators: readonly string[]
  example: string
  description: string
  /** 精确枚举取值（大小写敏感，source 除外）；填写后会对其它取值给出 warning。 */
  values?: readonly string[]
  /** 值补全候选（非枚举，仅作建议，不产生 warning）。 */
  hints?: readonly string[]
}

function pad2(n: number): string {
  return n < 10 ? `0${n}` : String(n)
}

function formatLocalDate(date: Date): string {
  return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}`
}

function recentDateHints(): string[] {
  const now = Date.now()
  const day = 24 * 60 * 60 * 1000
  return [formatLocalDate(new Date(now)), formatLocalDate(new Date(now - 7 * day)), formatLocalDate(new Date(now - 30 * day))]
}

const HOT_KEYWORDS: AssetSearchField = {
  key: 'text',
  label: '全文关键词',
  category: 'text',
  operators: ['=', '!='],
  example: 'text="后台"',
  description:
    '在站点内容 / 标题 / 主机 / IP 中模糊匹配（不区分大小写）；裸词与裸引号短语都等价于 text="…"（网站 value 的全文，记录粒度还会检索记录文本）。text 字段的 == 与 = 等价，不精确匹配。',
  hints: ['admin', '后台', '登录', '管理', '首页', 'api'],
}

export const ASSET_SEARCH_FIELDS: readonly AssetSearchField[] = [
  HOT_KEYWORDS,
  {
    key: 'host',
    label: '主机名',
    category: 'text',
    operators: ['=', '==', '!='],
    example: 'host="admin.example.com"',
    description: '主机名 / 域名：= 包含（模糊、不区分大小写）、== 精确匹配、!= 不包含（主机名为空的资产也算不包含）。',
    hints: ['admin', 'api', 'www', 'test', 'dev', 'staging'],
  },
  {
    key: 'domain',
    label: '域名（含子域）',
    category: 'domain',
    operators: ['=', '!='],
    example: 'domain="example.com"',
    description: '匹配该域名本身或其子域（host = 值 或 host 以 .值 结尾）；!= 取反。== 与 = 等价，>= / <= 会被忽略。',
  },
  {
    key: 'ip',
    label: 'IP 地址',
    category: 'text',
    operators: ['=', '!='],
    example: 'ip="10.0.0.1"',
    description: 'IP 地址：= 与 == 都按文本包含匹配，!= 不包含（IP 为空的资产也算不包含）。',
  },
  {
    key: 'port',
    label: '端口',
    category: 'number',
    operators: ['=', '!=', '>=', '<='],
    example: 'port="443"',
    description: '端口号（整数）：= 相等、!= 不等（端口为空也算不等）、>= / <= 数值范围。值必须是整数，否则后端编译查询时报错。',
    values: ['80', '443', '8080', '8443', '8000', '3000', '22', '3306', '6379', '9200'],
  },
  {
    key: 'status_code',
    label: '状态码',
    category: 'number',
    operators: ['=', '!=', '>=', '<='],
    example: 'status_code="200"',
    description: 'HTTP 响应状态码（整数）：= 相等、!= 不等（为空也算不等）、>= / <= 数值范围（写 2xx 用 status_code>=200 && status_code<=299）。值必须是整数。',
    values: ['200', '301', '302', '403', '404', '500', '502', '503'],
  },
  {
    key: 'title',
    label: '页面标题',
    category: 'text',
    operators: ['=', '==', '!='],
    example: 'title="后台"',
    description: '页面标题：= 包含（不区分大小写）、== 精确、!= 不包含（标题为空的资产也算不包含）。>= / <= 会被忽略按 = 处理。',
    hints: ['后台', '登录', '管理', '首页', '系统', 'index'],
  },
  {
    key: 'url',
    label: 'URL / 记录值',
    category: 'recordText',
    operators: ['=', '==', '!='],
    example: 'url="/admin/login"',
    description: '原始记录的值（通常是 URL / 路径）：= 包含、== 精确、!= 不包含；站点视图按「存在满足条件的记录」过滤，没有记录的站点不会命中。',
    hints: ['/admin', '/login', '/api', '/index', '.js', '.json'],
  },
  {
    key: 'method',
    label: '请求方法',
    category: 'recordText',
    operators: ['=', '==', '!='],
    example: 'method="POST"',
    description: '记录的 HTTP 方法（不区分大小写，值会转成大写后比较）：= 与 == 都是精确匹配，!= 不包含。',
    values: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'],
  },
  {
    key: 'content_type',
    label: '内容类型',
    category: 'recordText',
    operators: ['=', '==', '!='],
    example: 'content_type="json"',
    description: '记录的 Content-Type：= 包含（不区分大小写）、== 精确、!= 不包含。',
    hints: ['json', 'html', 'javascript', 'css', 'xml', 'plain', 'form'],
  },
  {
    key: 'app',
    label: '指纹 / 技术栈',
    category: 'app',
    operators: ['=', '!='],
    example: 'app="nginx"',
    description: '指纹匹配：指纹规则名精确相等（不区分大小写），或站点技术栈包含该值；= 与 == 等价，!= 取反；>= / <= 会被忽略。',
    hints: ['nginx', 'Apache', 'OpenResty', 'ThinkPHP', 'Spring Boot', 'Shiro', 'FastAPI', 'Vue', 'React', 'jQuery', 'WordPress'],
  },
  {
    key: 'protocol',
    label: '协议',
    category: 'token',
    operators: ['=', '!='],
    example: 'protocol="https"',
    description: '站点协议，精确匹配（大小写敏感）；其余操作符按 = 或 <> 处理。',
    values: ['http', 'https'],
  },
  {
    key: 'state',
    label: '巡检状态',
    category: 'token',
    operators: ['=', '!='],
    example: 'state="reachable"',
    description: '站点可达性状态，精确匹配（大小写敏感）；!= 时状态为空的资产也算不等。',
    values: ['reachable', 'pending', 'lost'],
  },
  {
    key: 'tag',
    label: '标签',
    category: 'tag',
    operators: ['=', '==', '!='],
    example: 'tag="重点"',
    description: '站点标签：= 任一标签包含（不区分大小写）、== 任一标签精确等于、!= 所有标签都不匹配（没有标签的资产也算匹配）。',
  },
  {
    key: 'note',
    label: '备注',
    category: 'text',
    operators: ['=', '==', '!='],
    example: 'note="内测"',
    description: '站点备注：= 包含（不区分大小写）、== 精确、!= 不包含（备注为空的资产也算不包含）。',
  },
  {
    key: 'starred',
    label: '星标',
    category: 'flag',
    operators: ['=', '!='],
    example: 'starred="true"',
    description: '是否已星标：只有 true / 1 / yes / y（小写）视为真，其余值都按假处理；!= 对真值判断取反。',
    values: ['true', 'false'],
  },
  {
    key: 'ignored',
    label: '已忽略',
    category: 'flag',
    operators: ['=', '!='],
    example: 'ignored="false"',
    description:
      '是否已忽略（真值判断同 starred）。注意：列表视图默认会额外排除已忽略资产，只有切到「已忽略」视图时 ignored="true" 才能查到结果。',
    values: ['true', 'false'],
  },
  {
    key: 'is_interface',
    label: '接口记录',
    category: 'flag',
    operators: ['=', '!='],
    example: 'is_interface="true"',
    description: '是否带「接口」类原始记录（接口 / 爬虫产物的发现依赖它，无记录的站点会被排除）；真值判断同 starred，!= 取反。',
    values: ['true', 'false'],
  },
  {
    key: 'source',
    label: '来源',
    category: 'token',
    operators: ['='],
    example: 'source="katana"',
    description: '来源：精确匹配记录的 source 或采集器名（evidence.collector，如 katana / dirscan），不区分大小写；!= 请改用其他条件组合。',
    hints: ['scan', 'passive', 'katana', 'dirscan', 'crawl', 'subfinder', 'nuclei'],
  },
  {
    key: 'icon_hash',
    label: '图标哈希',
    category: 'token',
    operators: ['=', '!='],
    example: 'icon_hash="e3b0c442…"',
    description: '站点图标的 SHA-256 十六进制哈希，精确匹配（即站点 icon_sha256）。',
  },
  {
    key: 'discovery_type',
    label: '发现方式',
    category: 'token',
    operators: ['=', '!='],
    example: 'discovery_type="new"',
    description: '资产被发现的方式（数据库默认 new），精确匹配、大小写敏感。',
    hints: ['new'],
  },
  {
    key: 'first_seen',
    label: '首次发现时间',
    category: 'date',
    operators: ['=', '>=', '<='],
    example: 'first_seen>="2026-12-01"',
    description:
      '资产首次发现时间：= 当天、>= 该日期起、<= 该日期（含当天）；值建议 YYYY-MM-DD。注意 != 在该字段上不生效，会被按 = 处理；非法日期可能被数据库拒绝。',
    hints: recentDateHints(),
  },
  {
    key: 'verified_at',
    label: '验证时间',
    category: 'date',
    operators: ['=', '>=', '<='],
    example: 'verified_at>="2026-12-01"',
    description:
      '站点最近一次核验 / 探活时间：= 当天、>= 该日期起、<= 该日期（含当天）；值建议 YYYY-MM-DD。!= 不生效（按 = 处理）。',
    hints: recentDateHints(),
  },
  {
    key: 'new_within',
    label: '最近新增',
    category: 'window',
    operators: ['='],
    example: 'new_within="7d"',
    description:
      '首次发现在最近 N 天内：值格式为 数字 + d（天）/ h（小时）/ m（分钟），如 7d、12h、30m；无法解析时后端按 7 天处理，而且所有操作符都按 = 处理。',
    values: ['1d', '7d', '14d', '30d', '90d'],
  },
  {
    key: 'verified_within',
    label: '最近验证',
    category: 'window',
    operators: ['='],
    example: 'verified_within="7d"',
    description: '最近一次核验在最近 N 天内：值格式 数字 + d / h / m（如 7d、12h）；无法解析按 7 天处理，操作符一律按 = 处理。',
    values: ['1d', '7d', '14d', '30d'],
  },
  {
    key: 'changed_within',
    label: '最近变更',
    category: 'window',
    operators: ['='],
    example: 'changed_within="24h"',
    description: '页面内容在最近 N 小时内发生过变更：值格式 数字 + d / h / m（如 24h、7d）；无法解析按 7 天处理，操作符一律按 = 处理。',
    values: ['1h', '6h', '24h', '3d', '7d'],
  },
]

export const ASSET_SEARCH_FIELD_MAP: ReadonlyMap<string, AssetSearchField> = new Map(
  ASSET_SEARCH_FIELDS.map((field) => [field.key, field]),
)

/** 关键词（全文）补全候选：当输入不是字段前缀时使用。 */
export const ASSET_SEARCH_KEYWORDS: readonly string[] = [
  'admin',
  'login',
  '后台',
  '登录',
  '管理',
  '首页',
  'api',
  'test',
  'dev',
  'staging',
  'beta',
  'internal',
  'dashboard',
  'swagger',
  'actuator',
  'graphql',
  'upload',
  'backup',
  'config',
  'robots.txt',
  'sitemap.xml',
]

/** 后端不支持的常见字段名 → 受支持字段（只用于未知字段提示，不是语法的一部分）。 */
const UNKNOWN_FIELD_ALIASES: Readonly<Record<string, string>> = {
  tech: 'app',
  technology: 'app',
  fingerprint: 'app',
  status: 'status_code',
  code: 'status_code',
  http_status: 'status_code',
  hostname: 'host',
  subdomain: 'domain',
  root_domain: 'domain',
  icon: 'icon_hash',
  favicon: 'icon_hash',
  star: 'starred',
  favourite: 'starred',
  favorite: 'starred',
  ignore: 'ignored',
  interface: 'is_interface',
  firstseen: 'first_seen',
  verified: 'verified_at',
  notes: 'note',
  server: 'host',
  title_text: 'title',
}

/** 与后端 match 候选顺序一致：== 必须先于 = 匹配。 */
const FIELD_OPERATORS = ['==', '!=', '>=', '<=', '='] as const
const FIELD_OPERATOR_RE = /^(==|!=|>=|<=|=)/
const UNKNOWN_FIELD_RE = /^([A-Za-z_][A-Za-z0-9_]*)\s*(?:==|!=|>=|<=|=|~|!~|>|<)/
const TEXT_BYTE_LIMIT = 1024
const CONTROL_CHAR_RE = /[\u0000\r\n]/
const TEXT_ENCODER = new TextEncoder()

function utf8Length(value: string): number {
  return TEXT_ENCODER.encode(value).length
}

export function escapeDslValue(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')
}

/** 规范化的 `field op "value"` 写法（用于标签与提示，不用于改写输入框）。 */
export function formatFieldCondition(field: string, operator: string, value: string): string {
  return `${field}${operator}"${escapeDslValue(value)}"`
}

export function recommendedOps(field: AssetSearchField): readonly string[] {
  return field.operators
}

function isSpaceChar(ch: string): boolean {
  return ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r'
}

function latinIdentifierChar(ch: string): boolean {
  return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch === '_'
}

// ---------------------------------------------------------------------------
// 解析器（镜像 repo/assets_dsl.go）
// ---------------------------------------------------------------------------

export interface QueryCondition {
  /** 在 raw（trim 后的查询串）中的起止下标；end 含裸词尾部空白。 */
  start: number
  end: number
  field: string | null
  operator: string | null
  value: string
  quoted: boolean
  bare: boolean
  connector: '&&' | '||' | null
  depth: number
  raw: string
}

export interface QueryParseError {
  message: string
  /** 1-based 字符（rune）位置，用于展示。 */
  position: number
  /** 出错「顶层主项」在 raw 内的起点，用于把错误片段做成可移除标签。 */
  itemStart: number
}

export interface ParsedQuery {
  raw: string
  conditions: QueryCondition[]
  hasParens: boolean
  usedAnd: boolean
  usedOr: boolean
  /** 带括号，或同时混用 && 与 ||（无法用扁平列表安全重建）。 */
  complex: boolean
  valid: boolean
  error: QueryParseError | null
}

class DslParseError extends Error {
  position: number
  itemStart: number

  constructor(message: string, position: number, itemStart: number) {
    super(message)
    this.name = 'DslParseError'
    this.position = position
    this.itemStart = itemStart
  }
}

class DslParser {
  src: string
  pos = 0
  conditions: QueryCondition[] = []
  hasParens = false
  usedAnd = false
  usedOr = false
  private depth = 0
  private topItemStart = 0

  constructor(src: string) {
    this.src = src
  }

  run(): void {
    this.parseOr()
    this.skipSpace()
    if (this.pos < this.src.length && this.pos === 0) {
      // 空串在 parseCond 中已报错；此处仅兜底，正常不会命中。
      this.fail('查询词为空', 1, 0)
    }
    if (this.pos < this.src.length) {
      this.fail('无法解析的剩余内容', this.pos + 1, this.pos)
    }
  }

  private fail(message: string, position: number, itemStart: number): never {
    throw new DslParseError(message, position, itemStart)
  }

  private skipSpace(): void {
    while (this.pos < this.src.length && isSpaceChar(this.src.charAt(this.pos))) {
      this.pos += 1
    }
  }

  private match(token: string): boolean {
    this.skipSpace()
    if (this.pos + token.length <= this.src.length && this.src.slice(this.pos, this.pos + token.length) === token) {
      this.pos += token.length
      return true
    }
    return false
  }

  private matchOperator(): string | null {
    for (const op of FIELD_OPERATORS) {
      if (this.src.startsWith(op, this.pos)) {
        this.pos += op.length
        return op
      }
    }
    return null
  }

  private parseOr(): void {
    this.parseAnd(null)
    while (this.match('||')) {
      this.usedOr = true
      this.parseAnd('||')
    }
  }

  private parseAnd(connector: '&&' | '||' | null): void {
    this.parsePrimary(connector)
    while (this.match('&&')) {
      this.usedAnd = true
      this.parsePrimary('&&')
    }
  }

  private parsePrimary(connector: '&&' | '||' | null): void {
    this.skipSpace()
    const start = this.pos
    if (this.depth === 0) this.topItemStart = start
    if (this.src.charAt(this.pos) === '(') {
      this.hasParens = true
      this.pos += 1
      this.depth += 1
      this.parseOr()
      this.skipSpace()
      if (this.src.charAt(this.pos) !== ')') {
        this.fail('缺少右括号', this.pos + 1, this.topItemStart)
      }
      this.pos += 1
      this.depth -= 1
      return
    }
    this.parseCond(connector)
  }

  private parseCond(connector: '&&' | '||' | null): void {
    this.skipSpace()
    const condStart = this.pos
    if (this.src.charAt(this.pos) === '"') {
      // 顶层裸引号短语：等价 text="…"
      this.pos += 1
      const phrase = this.readQuotedText('查询词', condStart)
      const value = phrase.trim()
      if (value === '') this.fail('查询词为空', this.pos + 1, condStart)
      const end = this.pos
      this.pushCondition({
        start: condStart,
        end,
        field: null,
        operator: null,
        value,
        quoted: true,
        bare: true,
        connector,
        raw: this.src.slice(condStart, end),
      })
      return
    }
    let fieldEnd = condStart
    while (fieldEnd < this.src.length && latinIdentifierChar(this.src.charAt(fieldEnd))) {
      fieldEnd += 1
    }
    const field = this.src.slice(condStart, fieldEnd)
    if (field !== '' && ASSET_SEARCH_FIELD_MAP.has(field)) {
      this.pos = fieldEnd
      this.skipSpace()
      const op = this.matchOperator()
      if (!op) {
        this.fail(`字段「${field}」后应为 =、==、!=、>= 或 <=`, this.pos + 1, condStart)
      }
      this.skipSpace()
      if (this.src.charAt(this.pos) !== '"') {
        this.fail('字段值必须放在双引号中', this.pos + 1, condStart)
      }
      this.pos += 1
      const value = this.readQuotedText('字段值', condStart)
      const end = this.pos
      this.pushCondition({
        start: condStart,
        end,
        field,
        operator: op,
        value,
        quoted: true,
        bare: false,
        connector,
        raw: this.src.slice(condStart, end),
      })
      return
    }
    // 裸词：读到 & | ( ) 或结尾，再 TrimSpace
    let rawEnd = condStart
    while (rawEnd < this.src.length) {
      const c = this.src.charAt(rawEnd)
      if (c === '&' || c === '|' || c === '(' || c === ')') break
      rawEnd += 1
    }
    this.pos = rawEnd
    const end = rawEnd
    const value = this.src.slice(condStart, end).trim()
    if (value === '') this.fail('查询词为空', this.pos + 1, condStart)
    this.checkText(value, '查询词', condStart)
    this.pushCondition({
      start: condStart,
      end,
      field: null,
      operator: null,
      value,
      quoted: false,
      bare: true,
      connector,
      raw: this.src.slice(condStart, end),
    })
  }

  private readQuotedText(label: '字段值' | '查询词', condStart: number): string {
    const sb: string[] = []
    while (this.pos < this.src.length) {
      const c = this.src.charAt(this.pos)
      if (c === '\\' && this.pos + 1 < this.src.length) {
        sb.push(this.src.charAt(this.pos + 1))
        this.pos += 2
        continue
      }
      if (c === '"') {
        this.pos += 1
        const text = sb.join('')
        this.checkText(text, label, condStart)
        return text
      }
      sb.push(c)
      this.pos += 1
    }
    this.fail('字符串缺少结束引号', this.pos + 1, condStart)
  }

  private checkText(text: string, label: '字段值' | '查询词', condStart: number): void {
    if (utf8Length(text) > TEXT_BYTE_LIMIT) {
      this.fail(`${label}超过 ${TEXT_BYTE_LIMIT} 字节`, this.pos + 1, condStart)
    }
    if (CONTROL_CHAR_RE.test(text)) {
      this.fail(`${label}包含控制字符`, this.pos + 1, condStart)
    }
  }

  private pushCondition(cond: Omit<QueryCondition, 'depth'>): void {
    this.conditions.push({ ...cond, depth: this.depth })
  }
}

export function parseAssetQuery(query: string): ParsedQuery {
  const raw = query.trim()
  const result: ParsedQuery = {
    raw,
    conditions: [],
    hasParens: false,
    usedAnd: false,
    usedOr: false,
    complex: false,
    valid: true,
    error: null,
  }
  if (raw === '') return result
  const parser = new DslParser(raw)
  try {
    parser.run()
  } catch (e) {
    if (!(e instanceof DslParseError)) throw e
    result.valid = false
    result.error = { message: e.message, position: e.position, itemStart: Math.min(Math.max(e.itemStart, 0), raw.length) }
  }
  result.conditions = parser.conditions
  result.hasParens = parser.hasParens
  result.usedAnd = parser.usedAnd
  result.usedOr = parser.usedOr
  result.complex = parser.hasParens || (parser.usedAnd && parser.usedOr)
  return result
}

// ---------------------------------------------------------------------------
// 字段语义 / 取值校验 / 条件评估
// ---------------------------------------------------------------------------

export interface OperatorDescription {
  meaning: string
  /** 该操作符在此字段上不生效（后端会按 = 或 <> 处理）时的提醒。 */
  warning?: string
}

const IGNORED_OP = (meaning: string, op: string): OperatorDescription => ({
  meaning,
  warning: `操作符 ${op} 在该字段上不生效，后端会按 = 处理。`,
})

/** 说明某字段上某操作符的真实语义（对照 repo/assets_dsl.go 的 buildCond）。 */
export function describeOperator(field: AssetSearchField, operator: string): OperatorDescription {
  const op = operator
  switch (field.category) {
    case 'number':
      if (op === '!=') return { meaning: '不等于该整数（字段为空也算不等于）' }
      if (op === '>=') return { meaning: '大于等于该整数' }
      if (op === '<=') return { meaning: '小于等于该整数' }
      return { meaning: '等于该整数' }
    case 'date':
      if (op === '>=') return { meaning: '日期大于等于该日期' }
      if (op === '<=') return { meaning: '日期小于等于该日期（含当天）' }
      if (op === '!=') {
        return { meaning: '等于该日期', warning: '操作符 != 在该字段上不生效，后端会按 = 处理（仍为等于该日期）。' }
      }
      return { meaning: '等于该日期（精确到天）' }
    case 'window':
      if (op === '=' || op === '==') return { meaning: '在该时间窗口内（列时间 >= now() - 间隔）' }
      return IGNORED_OP('在该时间窗口内', op)
    case 'flag':
      if (op === '=' || op === '==') return { meaning: '为真（只有 true / 1 / yes / y 视为真，其余值均为假）' }
      if (op === '!=') return { meaning: '为假（对真值判断取反）' }
      return IGNORED_OP('为真', op)
    case 'tag':
      if (op === '==') return { meaning: '任一标签精确等于该值' }
      if (op === '!=') return { meaning: '取反：不存在匹配的标签（没有标签的资产也算匹配）' }
      if (op === '<=' || op === '>=') return IGNORED_OP('任一标签包含该值（不区分大小写）', op)
      return { meaning: '任一标签包含该值（模糊、不区分大小写）' }
    case 'recordText':
      if (op === '==') {
        return { meaning: field.key === 'method' ? '精确匹配（值会转成大写后与请求方法比较）' : '精确匹配' }
      }
      if (op === '!=') return { meaning: '不包含该值（记录缺失也按不包含处理）' }
      if (op === '<=' || op === '>=') return IGNORED_OP('包含该值（模糊、不区分大小写）', op)
      return { meaning: '包含该值（模糊、不区分大小写）' }
    case 'token':
      if (op === '<=' || op === '>=') return IGNORED_OP('精确匹配', op)
      if (op === '!=') {
        if (field.key === 'source') {
          return { meaning: '精确匹配', warning: '操作符 != 在该字段上不生效，后端会按 = 处理（仍为等于该来源）。' }
        }
        return { meaning: '不匹配该值（字段为空也算不匹配）' }
      }
      return {
        meaning:
          field.key === 'source'
            ? '精确匹配（不区分大小写；同时比对记录的 source 与采集器名）'
            : '精确匹配（大小写敏感）',
      }
    case 'domain':
      if (op === '!=') return { meaning: '既不等于该域名，也不以 .该域名 结尾' }
      if (op === '<=' || op === '>=') return IGNORED_OP('匹配该域名本身或其子域', op)
      return { meaning: '匹配该域名本身或其子域（host = 值 或 host 以 .值 结尾）' }
    case 'app':
      if (op === '!=') return { meaning: '取反：指纹规则名与技术栈都不匹配' }
      if (op === '<=' || op === '>=') return IGNORED_OP('指纹匹配', op)
      return { meaning: '指纹规则名精确（不区分大小写）或站点技术栈包含该值' }
    default: {
      // text：text / title / host / ip / note
      if (field.key === 'text') {
        if (op === '!=') return { meaning: '不包含该关键词' }
        if (op === '<=' || op === '>=') return IGNORED_OP('包含该关键词（模糊、不区分大小写）', op)
        if (op === '==') return { meaning: '包含该关键词（text 字段的 == 与 = 等价，不精确匹配）' }
        return { meaning: '包含该关键词（在站点内容 / 标题 / 主机 / IP 中模糊匹配，不区分大小写）' }
      }
      if (op === '==') {
        if (field.key === 'host') return { meaning: '精确等于该主机名' }
        if (field.key === 'ip') return { meaning: '按文本包含匹配（ip 字段的 == 与 = 等价）' }
        return { meaning: '精确等于该值' }
      }
      if (op === '!=') return { meaning: '不包含该值（字段为空也算不包含）' }
      if (op === '<=' || op === '>=') return IGNORED_OP('包含该值（模糊、不区分大小写）', op)
      return { meaning: '包含该值（模糊、不区分大小写）' }
    }
  }
}

export interface FieldValueCheck {
  /** 后端会拒绝该查询（例如数字字段给了非整数）。 */
  error?: string
  /** 语法能过，但语义很可能是笔误 / 会被后端静默改写。 */
  warning?: string
}

const FLAG_KNOWN_VALUES = ['true', 'false', '1', '0', 'yes', 'no', 'y', 'n']

export function validateFieldValue(field: AssetSearchField, value: string): FieldValueCheck {
  switch (field.category) {
    case 'number':
      if (!/^[+-]?\d+$/.test(value)) {
        return { error: `字段「${field.key}」需要整数，「${value}」无法解析（后端会以语法错误拒绝该查询）。` }
      }
      return {}
    case 'flag':
      if (!FLAG_KNOWN_VALUES.includes(value)) {
        return {
          warning: `布尔取值建议写 true / false（只有 true、1、yes、y 视为真，其余值一律按假处理）；「${value}」会被当作假。`,
        }
      }
      return {}
    case 'window':
      if (!/^\d+[dhm]$/.test(value)) {
        return { warning: `时间窗口格式应为 数字 + d/h/m（如 7d、12h、30m）；「${value}」无法解析时后端按 7 天（7d）处理。` }
      }
      return {}
    case 'date':
      if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) {
        return { warning: `日期建议使用 YYYY-MM-DD 格式（如 2026-12-01）；「${value}」可能被数据库拒绝或与预期不符。` }
      }
      return {}
    case 'token': {
      if (!field.values || field.values.length === 0) return {}
      const caseInsensitive = field.key === 'source'
      const matched = field.values.some((candidate) =>
        caseInsensitive ? candidate.toLowerCase() === value.toLowerCase() : candidate === value,
      )
      if (!matched) {
        return {
          warning: `「${value}」不在常见取值中（${field.values.join(' / ')}），可能查不到结果；如确为系统内其它取值可忽略。`,
        }
      }
      return {}
    }
    default:
      return {}
  }
}

function detectUnknownField(bareValue: string): string | null {
  const m = UNKNOWN_FIELD_RE.exec(bareValue)
  if (!m) return null
  // 裸词里出现的已知字段前缀不会是字段写法（真字段会优先被 parseCond 识别），
  // 这里只处理大小写错误或完全未知的字段名。
  return unknownFieldNote(m[1], bareValue)
}

function unknownFieldNote(token: string, segment: string): string {
  const lower = token.toLowerCase()
  if (ASSET_SEARCH_FIELD_MAP.has(lower) && lower !== token) {
    return `字段名区分大小写，请写成小写 ${lower}（「${token}」不在白名单，整段「${segment}」会被当作全文关键词）。`
  }
  const alias = UNKNOWN_FIELD_ALIASES[lower]
  const fieldLabel = alias ? ASSET_SEARCH_FIELD_MAP.get(alias)?.label : undefined
  if (alias) {
    return `未知字段「${token}」：后端不会把它当字段，整段「${segment}」会作为全文关键词（含 = 与引号等字面量，通常查不到结果）。请改用 ${alias}="…"${fieldLabel ? `（${fieldLabel}）` : ''}。`
  }
  return `未知字段「${token}」：后端不会把它当字段，整段「${segment}」会作为全文关键词（含 = 与引号等字面量，通常查不到结果）。请从下方字段帮助中选择受支持的字段，或删除等号后的内容。`
}

interface ConditionEvaluation {
  kind: 'filter' | 'keyword' | 'warning' | 'error'
  label: string
  tooltip: string
}

function fieldTooltip(field: AssetSearchField, operator: string, extra: string | null): string {
  const meaning = describeOperator(field, operator).meaning
  const lines = [
    `${field.key}（${field.label}）：${field.description}`,
    `操作符 ${operator}：${meaning}`,
    `示例：${field.example}`,
  ]
  if (extra) lines.push(extra)
  lines.push('点击 × 移除该条件并重新应用查询。')
  return lines.join('\n')
}

function evaluateCondition(cond: QueryCondition): ConditionEvaluation {
  if (cond.bare || cond.field === null) {
    const unknown = cond.quoted ? null : detectUnknownField(cond.value)
    if (unknown) {
      return {
        kind: 'warning',
        label: `关键词：${cond.value}`,
        tooltip: `${unknown}\n当前仍按「全文关键词」展示：点击 × 可移除该片段。`,
      }
    }
    return {
      kind: 'keyword',
      label: `关键词：${cond.value}`,
      tooltip: `全文关键词（等价于 text="${escapeDslValue(cond.value)}"）：在站点内容 / 标题 / 主机 / IP 中模糊匹配（不区分大小写）。\n点击 × 移除该关键词并重新应用查询。`,
    }
  }
  const field = ASSET_SEARCH_FIELD_MAP.get(cond.field)
  const op = cond.operator ?? '='
  if (!field) {
    // 形如 `hostname="a"` 的未知字段：不作为有效筛选标签，降级为 warning（可移除，移除时按源码切片重建查询）。
    const unknownName = cond.field ?? ''
    const alias = UNKNOWN_FIELD_ALIASES[unknownName.toLowerCase()]
    const fieldLabel = alias ? ASSET_SEARCH_FIELD_MAP.get(alias)?.label : undefined
    const hint = alias
      ? `请改用 ${alias}="${escapeDslValue(cond.value)}"${fieldLabel ? `（${fieldLabel}）` : ''}；`
      : ''
    return {
      kind: 'warning',
      label: `${unknownName}${op}"${cond.value}"`,
      tooltip: `不支持的字段「${unknownName}」：后端 DSL 仅接受白名单字段，该片段不是有效筛选条件，提交后会被 query-check 拒绝或按全文关键词处理。\n${hint}可点击 × 移除该片段，或直接在搜索框中改写后重新应用。`,
    }
  }
  const label = formatFieldCondition(field.key, op, cond.value)
  const opInfo = describeOperator(field, op)
  const valInfo = validateFieldValue(field, cond.value)
  if (valInfo.error) {
    return { kind: 'error', label, tooltip: fieldTooltip(field, op, `取值有误：${valInfo.error}`) }
  }
  const problems: string[] = []
  if (opInfo.warning) problems.push(opInfo.warning)
  if (valInfo.warning) problems.push(valInfo.warning)
  if (problems.length > 0) {
    return { kind: 'warning', label, tooltip: fieldTooltip(field, op, `注意：${problems.join('；')}`) }
  }
  return { kind: 'filter', label, tooltip: fieldTooltip(field, op, null) }
}

// ---------------------------------------------------------------------------
// 动态筛选标签（由解析结果构建，可源码级删除并重建 q）
// ---------------------------------------------------------------------------

export type QueryTagKind = 'filter' | 'keyword' | 'warning' | 'error' | 'full'

export interface AssetQueryTagView {
  id: string
  label: string
  kind: QueryTagKind
  tooltip: string
  closable: boolean
  /** 点击 × 后应写回输入框并应用的新查询串；null 表示不可移除（当前不会出现）。 */
  nextQ: string | null
}

export interface AssetQueryTagsView {
  tags: AssetQueryTagView[]
  complex: boolean
  valid: boolean
  error: string | null
  filterCount: number
  keywordCount: number
  /** warning + error 条件数（语法错误片段不计入，见 tags）。 */
  warningCount: number
}

/**
 * 把查询串解析成可渲染的条件标签：
 * - 简单查询（无括号、不混用 && / ||）：每个条件一个标签，nextQ 为「源码切片」删除该条件后的查询串；
 *   移除时保留其余条件的原始写法（引号、转义、空格），只裁掉相邻连接符 / 首尾悬挂连接符。
 * - 复杂查询（带括号或混用 && / ||）：退化为单个「完整查询」标签，nextQ = ''（整条清空），
 *   tooltip 说明原因，避免重建破坏优先级。
 * - 语法错误：已解析出的条件照常成标签，末尾追加一个 error 标签（该片段不是筛选条件）。
 */
export function buildQueryTagViews(query: string, idPrefix = 'query'): AssetQueryTagsView {
  const parsed = parseAssetQuery(query)
  const lead = query.length - query.trimStart().length
  const evaluated = parsed.conditions.map((cond) => ({ cond, ev: evaluateCondition(cond) }))
  let filterCount = 0
  let keywordCount = 0
  let warningCount = 0
  for (const item of evaluated) {
    if (item.ev.kind === 'filter') filterCount += 1
    else if (item.ev.kind === 'keyword') keywordCount += 1
    else warningCount += 1
  }

  if (parsed.complex) {
    const issueCount = warningCount + (parsed.error ? 1 : 0)
    const lines = [
      `这是带括号或混用 && / || 的复杂查询，共解析出 ${evaluated.length} 个条件。为避免破坏逻辑优先级，不逐条拆成标签。`,
      '如需增删条件，请在搜索框中修改后重新应用；点击 × 会清空整条查询。',
    ]
    if (parsed.error) {
      lines.unshift(`语法错误（第 ${lead + parsed.error.position} 字符）：${parsed.error.message}`)
    } else if (issueCount > 0) {
      lines.unshift(`有 ${issueCount} 处需要注意（取值或操作符可能不符合后端语义），悬停各标签可查看。`)
    }
    const parts = ['完整查询', `${evaluated.length} 个条件`]
    if (issueCount > 0) parts.push(`${issueCount} 处需注意`)
    const hasError = parsed.error !== null || evaluated.some((item) => item.ev.kind === 'error')
    const tags: AssetQueryTagView[] = [
      {
        id: `${idPrefix}-full`,
        label: parts.join(' · '),
        kind: hasError ? 'error' : 'full',
        tooltip: lines.join('\n'),
        closable: true,
        nextQ: '',
      },
    ]
    return {
      tags,
      complex: true,
      valid: parsed.valid,
      error: parsed.error ? parsed.error.message : null,
      filterCount,
      keywordCount,
      warningCount,
    }
  }

  interface Item {
    start: number
    end: number
    /** 错误片段没有条件（cond 为 null），重建时按连接符规则处理。 */
    cond: QueryCondition | null
    tag: Omit<AssetQueryTagView, 'nextQ'>
  }
  const items: Item[] = evaluated.map((item, index) => ({
    start: item.cond.start,
    end: item.cond.end,
    cond: item.cond,
    tag: { id: `${idPrefix}-${index}`, label: item.ev.label, kind: item.ev.kind, tooltip: item.ev.tooltip, closable: true },
  }))
  if (parsed.error) {
    const start = Math.min(Math.max(parsed.error.itemStart, 0), parsed.raw.length)
    const snippet = parsed.raw.slice(start).trim()
    const position = lead + parsed.error.position
    items.push({
      start,
      end: parsed.raw.length,
      cond: null,
      tag: {
        id: `${idPrefix}-error`,
        label: snippet !== '' ? snippet : `语法错误：${parsed.error.message}`,
        kind: 'error',
        tooltip: `语法错误（第 ${position} 字符）：${parsed.error.message}\n该片段不构成有效的筛选条件；可点击 × 移除，或在搜索框中补全后再应用。`,
        closable: true,
      },
    })
  }
  const tags: AssetQueryTagView[] = items.map((item, index) => {
    const prev = index > 0 ? items[index - 1] : null
    const next = index + 1 < items.length ? items[index + 1] : null
    let nextQ: string
    if (prev && next) {
      // 移除中间项：两侧条件都要保留，必须补回连接符，否则会拼成 host="a"title="x"。
      // 平面查询里连接符彼此一致（混用 && / || 已归入 complex），沿用被移除项与后一项之间的连接符。
      const connector = next.cond?.connector ?? '&&'
      nextQ = `${query.slice(0, lead + prev.end).trimEnd()} ${connector} ${query.slice(lead + next.start).trimStart()}`.trim()
    } else if (prev) {
      // 移除末项：prev.end 之后只剩连接符与空白，一并丢掉，避免残留 "a &&"。
      nextQ = query.slice(0, lead + prev.end).trim().replace(/\s*(&&|\|\|)\s*$/, '').trim()
    } else if (next) {
      // 移除首项：next.start 之前只剩连接符与空白；错误片段则从 itemStart 起截掉剩余全部内容。
      nextQ = query.slice(lead + next.start).trim().replace(/^(&&|\|\|)\s*/, '').trim()
    } else {
      nextQ = ''
    }
    return { ...item.tag, nextQ }
  })
  return {
    tags,
    complex: false,
    valid: parsed.valid,
    error: parsed.error ? parsed.error.message : null,
    filterCount,
    keywordCount,
    warningCount,
  }
}

// ---------------------------------------------------------------------------
// 三段式补全：field → operator → value（以及自由文本 / 完成态）
// ---------------------------------------------------------------------------

export type HelpStage = 'field' | 'operator' | 'value' | 'text' | 'complete'

export type StatusTone = 'muted' | 'success' | 'warning' | 'error'

export interface HelpSuggestion {
  id: string
  kind: 'field' | 'operator' | 'value' | 'keyword' | 'connector'
  label: string
  detail: string
  insertText: string
  /** 填入后是否补一个空格并把光标放在空格之后（字段/操作符为 false，光标紧随其后）。 */
  trailingSpace?: boolean
  /** 关键词已完整输入：Enter / 点击直接按当前文本搜索（不修改输入框）。 */
  confirmOnly?: boolean
}

export interface SearchHelpContext {
  stage: HelpStage
  /** 当前片段的起点（query 内的绝对下标，跳过连接符、括号后的空白）。 */
  segmentStart: number
  hasQuery: boolean
  field: string | null
  operator: string | null
  valuePrefix: string
  quoted: boolean
  suggestions: HelpSuggestion[]
  /** 默认高亮项；-1 表示无高亮（Enter 直接应用查询）。 */
  activeIndex: number
  status: { tone: StatusTone; text: string }
  /** Enter 不选建议而直接按当前文本搜索（自由文本段 / 未闭合的引号值）。 */
  ambiguity: boolean
  /** 当前输入是否已构成可提交查询（半截条件为 false，Enter 会被拦截）。 */
  canApply: boolean
  note: string | null
  emptyHint: string | null
}

/**
 * 当前片段起点：跳过双引号字符串（支持反斜杠转义），把 `&&`、`||`、`(`、`)` 之后视为新片段。
 * 单个 `&` / `|` 不算边界，留给 text 段按前缀提示 `&&` / `||`。
 */
export function findSegmentStart(value: string): number {
  let inQuote = false
  let escaped = false
  let base = 0
  for (let i = 0; i < value.length; i += 1) {
    const ch = value.charAt(i)
    if (inQuote) {
      if (escaped) {
        escaped = false
        continue
      }
      if (ch === '\\') {
        escaped = true
        continue
      }
      if (ch === '"') inQuote = false
      continue
    }
    if (ch === '"') {
      inQuote = true
      continue
    }
    if ((ch === '&' && value.charAt(i + 1) === '&') || (ch === '|' && value.charAt(i + 1) === '|')) {
      base = i + 2
      i += 1
      continue
    }
    if (ch === '(' || ch === ')') {
      base = i + 1
    }
  }
  return base
}

function splitFieldToken(segment: string): { fieldToken: string; rest: string } {
  let end = 0
  while (end < segment.length && latinIdentifierChar(segment.charAt(end))) end += 1
  const fieldToken = segment.slice(0, end)
  let restStart = end
  while (restStart < segment.length && isSpaceChar(segment.charAt(restStart))) restStart += 1
  return { fieldToken, rest: segment.slice(restStart) }
}

function isFieldPrefix(lowerToken: string): boolean {
  if (lowerToken === '') return false
  for (const field of ASSET_SEARCH_FIELDS) {
    if (field.key.startsWith(lowerToken)) return true
  }
  return false
}

function currentWordPrefix(segment: string): string {
  const m = /[^\s()]*$/.exec(segment)
  return m ? m[0] : ''
}

function findClosingQuoteIndex(body: string): number {
  for (let i = 0; i < body.length; i += 1) {
    if (body.charAt(i) === '\\') {
      i += 1
      continue
    }
    if (body.charAt(i) === '"') return i
  }
  return -1
}

function decodeEscapes(raw: string): string {
  let out = ''
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw.charAt(i)
    if (ch === '\\' && i + 1 < raw.length) {
      out += raw.charAt(i + 1)
      i += 1
      continue
    }
    out += ch
  }
  return out
}

function valueCandidates(field: AssetSearchField): readonly string[] {
  return field.values ?? field.hints ?? []
}

function fieldSuggestionsFor(prefix: string): HelpSuggestion[] {
  const lower = prefix.toLowerCase()
  return ASSET_SEARCH_FIELDS.filter((field) => field.key.startsWith(lower)).map((field) => ({
    id: `field:${field.key}`,
    kind: 'field' as const,
    label: field.key,
    detail: `${field.label} · 操作符 ${field.operators.join(' ')} · 例 ${field.example}`,
    insertText: field.key,
    trailingSpace: false,
  }))
}

function operatorSuggestionsFor(field: AssetSearchField, typed: string): HelpSuggestion[] {
  return field.operators
    .filter((op) => op.startsWith(typed))
    .map((op) => ({
      id: `op:${field.key}:${op}`,
      kind: 'operator' as const,
      label: op,
      detail: `${field.key} ${op}：${describeOperator(field, op).meaning}`,
      insertText: op,
      trailingSpace: false,
    }))
}

function valueSuggestionsFor(field: AssetSearchField, operator: string, prefix: string): HelpSuggestion[] {
  const lower = prefix.toLowerCase()
  const meaning = describeOperator(field, operator).meaning
  return valueCandidates(field)
    .filter((candidate) => lower === '' || candidate.toLowerCase().startsWith(lower))
    .slice(0, 12)
    .map((candidate) => {
      const insertText = `"${escapeDslValue(candidate)}"`
      return {
        id: `value:${field.key}:${operator}:${candidate}`,
        kind: 'value' as const,
        label: `${field.key}${operator}${insertText}`,
        detail: meaning,
        insertText,
        trailingSpace: true,
      }
    })
}

function connectorSuggestion(op: '&&' | '||'): HelpSuggestion {
  return {
    id: `connector:${op}`,
    kind: 'connector',
    label: op,
    detail: op === '&&' ? '并且：追加下一个筛选条件（优先级高于 ||）' : '或者：追加另一个可选的筛选条件',
    insertText: op,
    trailingSpace: true,
  }
}

function connectorSuggestions(): HelpSuggestion[] {
  return [connectorSuggestion('&&'), connectorSuggestion('||')]
}

function keywordSuggestion(keyword: string, confirmOnly: boolean): HelpSuggestion {
  return {
    id: `keyword:${keyword}`,
    kind: 'keyword',
    label: keyword,
    detail: confirmOnly ? '全文关键词已完整：按 Enter 或点击直接搜索' : '全文关键词（等价 text="…"）：Tab 或点击填入',
    insertText: keyword,
    trailingSpace: true,
    confirmOnly,
  }
}

function valuePrompt(field: AssetSearchField): string {
  if (valueCandidates(field).length > 0) {
    return `从候选值中选择，或输入自定义值（示例 ${field.example}）`
  }
  switch (field.category) {
    case 'date':
      return '日期 YYYY-MM-DD'
    case 'window':
      return '数字 + d / h / m，如 7d、12h、30m'
    case 'flag':
      return 'true / false'
    case 'number':
      return '整数'
    default:
      return `输入值（示例 ${field.example}）`
  }
}

function valueEmptyHint(field: AssetSearchField, operator: string): string {
  return `没有匹配的候选值：请输入值并加双引号，例如 ${field.key}${operator}"…"`
}

/**
 * 分析输入框当前片段，给出三段式补全上下文。纯函数，可随每次按键重算。
 * 注意：treated as「镜像后端」的宽松解析——不完整的输入只用于提示，不会作为查询应用。
 */
export function analyzeSearchContext(value: string): SearchHelpContext {
  const hasQuery = value.trim() !== ''
  const segmentStart = findSegmentStart(value)
  const rawSeg = value.slice(segmentStart)
  let segLead = 0
  while (segLead < rawSeg.length && isSpaceChar(rawSeg.charAt(segLead))) segLead += 1
  const absStart = segmentStart + segLead
  const segFull = rawSeg.slice(segLead)
  let segEnd = segFull.length
  while (segEnd > 0 && isSpaceChar(segFull.charAt(segEnd - 1))) segEnd -= 1
  const seg = segFull.slice(0, segEnd)

  interface FinishOpts {
    field?: string | null
    operator?: string | null
    valuePrefix?: string
    quoted?: boolean
    suggestions?: HelpSuggestion[]
    activeIndex?: number
    statusText: string
    statusTone: StatusTone
    ambiguity?: boolean
    canApply?: boolean
    note?: string | null
    emptyHint?: string | null
  }

  const finish = (stage: HelpStage, opts: FinishOpts): SearchHelpContext => {
    const suggestions = opts.suggestions ?? []
    return {
      stage,
      segmentStart: absStart,
      hasQuery,
      field: opts.field ?? null,
      operator: opts.operator ?? null,
      valuePrefix: opts.valuePrefix ?? '',
      quoted: opts.quoted ?? false,
      suggestions,
      activeIndex: opts.activeIndex !== undefined ? opts.activeIndex : suggestions.length > 0 ? 0 : -1,
      status: { tone: opts.statusTone, text: opts.statusText },
      ambiguity: opts.ambiguity ?? false,
      canApply: opts.canApply ?? false,
      note: opts.note ?? null,
      emptyHint: opts.emptyHint ?? null,
    }
  }

  const textStage = (segText: string): SearchHelpContext => {
    const word = currentWordPrefix(segText)
    const lower = word.toLowerCase()
    const suggestions: HelpSuggestion[] = []
    if (word !== '') {
      if ('&&'.startsWith(word)) suggestions.push(connectorSuggestion('&&'))
      if ('||'.startsWith(word)) suggestions.push(connectorSuggestion('||'))
      if (lower !== '') {
        const seen = new Set<string>()
        for (const keyword of ASSET_SEARCH_KEYWORDS) {
          const keywordLower = keyword.toLowerCase()
          if (seen.has(keywordLower)) continue
          if (keywordLower === lower) {
            seen.add(keywordLower)
            suggestions.push(keywordSuggestion(keyword, true))
          } else if (keywordLower.includes(lower)) {
            seen.add(keywordLower)
            suggestions.push(keywordSuggestion(keyword, false))
          }
        }
      }
    } else if (segText.trim() !== '') {
      suggestions.push(connectorSuggestion('&&'), connectorSuggestion('||'))
    }
    const trimmed = segText.trim()
    const quotedPhrase = trimmed.startsWith('"')
    return finish('text', {
      suggestions,
      statusText: quotedPhrase
        ? '自由文本：整段引号短语会作为全文关键词搜索'
        : '自由文本：Enter 按当前文本作为全文关键词搜索（等价 text="…"）',
      statusTone: 'muted',
      ambiguity: true,
      canApply: true,
      emptyHint:
        suggestions.length === 0
          ? '没有匹配的候选：按 Enter 直接作为全文关键词搜索；需要字段筛选请先输入字段名，如 host="…"'
          : null,
    })
  }

  const completeValue = (field: AssetSearchField, operator: string, rawValue: string): SearchHelpContext => {
    const opInfo = describeOperator(field, operator)
    const valInfo = validateFieldValue(field, rawValue)
    const notes: string[] = []
    if (opInfo.warning) notes.push(opInfo.warning)
    if (valInfo.warning) notes.push(valInfo.warning)
    if (valInfo.error) notes.push(valInfo.error)
    const hasProblem = notes.length > 0
    const tone: StatusTone = valInfo.error ? 'error' : hasProblem ? 'warning' : 'success'
    const statusText = valInfo.error
      ? `取值有误：${valInfo.error}`
      : hasProblem
        ? `条件已完整，但需注意：${notes[0]}`
        : `条件完整：${formatFieldCondition(field.key, operator, rawValue)} —— 按 Enter 搜索，或继续追加条件`
    return finish('complete', {
      field: field.key,
      operator,
      valuePrefix: rawValue,
      quoted: true,
      suggestions: connectorSuggestions(),
      activeIndex: -1,
      statusText,
      statusTone: tone,
      note: hasProblem ? notes.join('；') : null,
      canApply: true,
      emptyHint: null,
    })
  }

  if (seg === '') {
    const trimmedValue = value.replace(/\s+$/, '')
    if (trimmedValue.endsWith(')') && parseAssetQuery(value).valid) {
      return finish('complete', {
        suggestions: connectorSuggestions(),
        activeIndex: -1,
        statusText: '条件完整：按 Enter 搜索，或追加 && / || 连接下一个条件',
        statusTone: 'success',
        canApply: true,
      })
    }
    return finish('field', {
      suggestions: fieldSuggestionsFor(''),
      statusText: hasQuery ? '① 字段：继续选择下一个字段，或输入关键词' : '① 字段：先选字段，再选操作符、填值',
      statusTone: 'muted',
      canApply: false,
      emptyHint: null,
    })
  }

  const { fieldToken, rest } = splitFieldToken(seg)
  const owningField = fieldToken !== '' ? ASSET_SEARCH_FIELD_MAP.get(fieldToken) : undefined
  const lowerToken = fieldToken.toLowerCase()

  if (rest === '') {
    if (owningField) {
      return finish('operator', {
        field: owningField.key,
        suggestions: operatorSuggestionsFor(owningField, ''),
        statusText: `② 操作符：${owningField.key}（${owningField.label}）`,
        statusTone: 'muted',
        emptyHint: `请选择操作符（${owningField.operators.join(' ')}）`,
        canApply: false,
      })
    }
    if (isFieldPrefix(lowerToken)) {
      const isLowercaseExact = ASSET_SEARCH_FIELDS.some((field) => field.key === lowerToken)
      return finish('field', {
        suggestions: fieldSuggestionsFor(fieldToken),
        statusText: '① 字段：从建议中选择（Enter / Tab 填入）',
        statusTone: 'muted',
        note: isLowercaseExact
          ? `字段名区分大小写：应写作小写「${lowerToken}」；当前写法会被当作全文关键词。`
          : null,
        canApply: false,
      })
    }
    return textStage(segFull)
  }

  if (owningField) {
    const restTrim = rest.replace(/\s+$/, '')
    const opMatch = FIELD_OPERATOR_RE.exec(restTrim)
    if (!opMatch) {
      const ops = operatorSuggestionsFor(owningField, restTrim)
      const opsText = owningField.operators.join(' ')
      return finish('operator', {
        field: owningField.key,
        suggestions: ops,
        statusText: `② 操作符：${owningField.key}（${owningField.label}）`,
        statusTone: 'muted',
        note:
          ops.length === 0
            ? `字段「${owningField.key}」后需要操作符：${opsText}（值必须用双引号包裹，如 ${owningField.example}）。`
            : null,
        emptyHint:
          ops.length === 0 ? `没有匹配「${restTrim}」的操作符，可用：${opsText}` : null,
        canApply: false,
      })
    }
    const op = opMatch[1]
    const afterOpRaw = restTrim.slice(op.length)
    let afterOpLead = 0
    while (afterOpLead < afterOpRaw.length && isSpaceChar(afterOpRaw.charAt(afterOpLead))) afterOpLead += 1
    const afterOp = afterOpRaw.slice(afterOpLead)

    if (afterOp === '') {
      return finish('value', {
        field: owningField.key,
        operator: op,
        valuePrefix: '',
        suggestions: valueSuggestionsFor(owningField, op, ''),
        statusText: `③ 值：${owningField.key}${op} —— ${valuePrompt(owningField)}`,
        statusTone: 'muted',
        note: `字段值必须用双引号包裹，例如 ${owningField.example}；从下方选择候选值会自动补上引号并闭合。`,
        emptyHint: valueEmptyHint(owningField, op),
        canApply: false,
      })
    }

    if (afterOp.charAt(0) === '"') {
      const body = afterOp.slice(1)
      const closeIdx = findClosingQuoteIndex(body)
      if (closeIdx < 0) {
        const prefix = decodeEscapes(body)
        return finish('value', {
          field: owningField.key,
          operator: op,
          valuePrefix: prefix,
          quoted: true,
          suggestions: valueSuggestionsFor(owningField, op, prefix),
          statusText: `③ 值：${owningField.key}${op}"${prefix}"（还缺结束引号）`,
          statusTone: 'muted',
          note: '值以双引号开始，还需要一个结束的双引号 "；继续输入即可，或从下方选择候选值自动补全。',
          emptyHint: valueEmptyHint(owningField, op),
          canApply: false,
        })
      }
      const rawValue = decodeEscapes(body.slice(0, closeIdx))
      const trailing = body.slice(closeIdx + 1).trim()
      if (trailing !== '') return textStage(segFull)
      return completeValue(owningField, op, rawValue)
    }

    // 值没加引号：只要后面没有其它 token 就按「值输入中」提示，回车 / Tab 选候选会自动补引号。
    let rawValueEnd = 0
    while (rawValueEnd < afterOp.length) {
      const c = afterOp.charAt(rawValueEnd)
      if (isSpaceChar(c) || c === '&' || c === '|' || c === '(' || c === ')') break
      rawValueEnd += 1
    }
    const rawValue = afterOp.slice(0, rawValueEnd)
    const trailing = afterOp.slice(rawValueEnd).trim()
    if (trailing !== '') return textStage(segFull)
    return finish('value', {
      field: owningField.key,
      operator: op,
      valuePrefix: rawValue,
      quoted: false,
      suggestions: valueSuggestionsFor(owningField, op, rawValue),
      statusText: `③ 值：${owningField.key}${op}${rawValue}（缺少双引号）`,
      statusTone: 'warning',
      note: `字段值必须用双引号包裹，例如 ${owningField.example}。按 Enter / Tab 或点击候选值会自动补上引号并闭合。`,
      emptyHint: valueEmptyHint(owningField, op),
      canApply: false,
    })
  }

  // 不是白名单字段：`foo="bar"` / `foo=bar` 整段会被后端当作裸词关键词（包含 = 与引号字面量）
  if (FIELD_OPERATOR_RE.test(rest)) {
    return finish('text', {
      suggestions: [],
      statusText: '自由文本：整段会按全文关键词处理（含 = 与引号字面量）',
      statusTone: 'warning',
      note: `${unknownFieldNote(fieldToken, seg)}`,
      ambiguity: true,
      canApply: true,
      emptyHint: '按 Enter 仍会提交该全文关键词；建议改用受支持的字段，或删除等号后的内容',
    })
  }
  return textStage(segFull)
}

export interface SuggestionApplication {
  value: string
  cursor: number
}

/**
 * 把补全建议应用到输入框：只改写「当前片段」（segmentStart 之后到结尾），保留前面的内容；
 * 返回新值与新的光标位置。纯函数。
 */
export function applySuggestionToInput(
  value: string,
  segmentStart: number,
  stage: HelpStage,
  suggestion: HelpSuggestion,
): SuggestionApplication {
  const base = Math.min(Math.max(segmentStart, 0), value.length)
  const raw = value.slice(base)
  const tailMatch = /\s*$/.exec(raw)
  const tail = tailMatch ? tailMatch[0] : ''
  const segEndIdx = raw.length - tail.length
  const seg = raw.slice(0, segEndIdx)
  const leadMatch = /^\s*/.exec(seg)
  const leading = leadMatch ? leadMatch[0] : ''
  const core = seg.slice(leading.length)

  let newCore = core
  let newTail = tail
  let cursorInCore = core.length

  switch (stage) {
    case 'field': {
      newCore = suggestion.insertText
      newTail = ' '
      cursorInCore = newCore.length
      break
    }
    case 'operator': {
      const { rest } = splitFieldToken(core)
      const restStart = core.length - rest.length
      newCore = `${core.slice(0, restStart)}${suggestion.insertText}`
      newTail = ' '
      cursorInCore = newCore.length
      break
    }
    case 'value': {
      const { rest } = splitFieldToken(core)
      const restStart = core.length - rest.length
      const m = FIELD_OPERATOR_RE.exec(rest)
      const opLen = m ? m[1].length : 0
      const afterOpRaw = rest.slice(opLen)
      let afterOpLead = 0
      while (afterOpLead < afterOpRaw.length && isSpaceChar(afterOpRaw.charAt(afterOpLead))) afterOpLead += 1
      const insertAt = restStart + opLen + afterOpLead
      newCore = `${core.slice(0, insertAt)}${suggestion.insertText}`
      newTail = ' '
      cursorInCore = newCore.length
      break
    }
    case 'text': {
      if (suggestion.kind === 'connector' || suggestion.kind === 'keyword') {
        const word = currentWordPrefix(core)
        const prefix = core.slice(0, core.length - word.length)
        newCore = `${prefix}${suggestion.insertText} `
        newTail = ''
        cursorInCore = newCore.length
      } else {
        newCore = `${suggestion.insertText} `
        newTail = ''
        cursorInCore = newCore.length
      }
      break
    }
    case 'complete': {
      if (suggestion.kind === 'connector') {
        newCore = `${core} ${suggestion.insertText} `
        newTail = ''
        cursorInCore = newCore.length
      }
      break
    }
    default:
      break
  }

  const newRaw = `${leading}${newCore}${newTail}`
  return { value: `${value.slice(0, base)}${newRaw}`, cursor: base + leading.length + cursorInCore }
}

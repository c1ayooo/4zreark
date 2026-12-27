// 模板工作台共享助手（docs/UI-DESIGN.md §6.18）：
// 受限协议前置扫描 + 后端校验错误解析。前端检查只做提示与拦截先行，
// 安全判定以后端守卫为准（service/nuclei_workbench.go，AGENTS 硬规则 3/9）。

import type { POC } from '@/api/pocs'

/** 受限协议块 → 拦截原因（与后端 restrictedProtocolBlocks 同一组键） */
export const RESTRICTED_PROTOCOLS: Record<string, string> = {
  code: '本地代码执行',
  headless: '无头浏览器',
  file: '本地文件读取',
  workflows: '工作流编排',
}

/** 受限协议命中：key ＋ 首次出现行号（1 起，供点击定位） */
export interface RestrictedHit {
  key: string
  line: number
}

/**
 * 扫描模板 YAML 声明的受限协议块。按行匹配「键:」形态（任意缩进，键比较
 * 不分大小写），与后端遍历整棵 YAML 树的口径一致；这里是提示用途，
 * 误报只会多打一个徽标，不会放过任何内容（后端守卫兜底）。
 */
export function scanRestrictedProtocols(content: string): RestrictedHit[] {
  if (!content) return []
  const firstLine = new Map<string, number>()
  const lines = content.split('\n')
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:(\s|$)/)
    if (!m) continue
    const key = m[1].toLowerCase()
    if (key in RESTRICTED_PROTOCOLS && !firstLine.has(key)) {
      firstLine.set(key, i + 1)
    }
  }
  return [...firstLine].map(([key, line]) => ({ key, line }))
}

export function hasRestrictedProtocols(content: string): boolean {
  return scanRestrictedProtocols(content).length > 0
}

/** 列表「受限协议」徽标与调试入口的不可执行判定 */
export function pocHasRestrictedProtocols(poc: Pick<POC, 'content'>): boolean {
  return hasRestrictedProtocols(poc.content)
}

/** 一条可定位的校验错误：line 有值时点击可跳到文本域对应行 */
export interface TemplateErrorItem {
  text: string
  line?: number
}

const GUARD_HEADER = '模板安全守卫拒绝'

/** 从错误串里提取行号：守卫写「第 N 行」，YAML 解析器写「line N」 */
function extractLine(text: string): number | undefined {
  const zh = text.match(/第\s*(\d+)\s*行/)
  if (zh) return Number(zh[1])
  const en = text.match(/\bline\s+(\d+)/i)
  if (en) return Number(en[1])
  return undefined
}

/**
 * 把后端错误串拆成逐条展示的列表（UI-DESIGN §6.18：错误定位是硬要求，
 * 不能只弹「校验失败」）：
 * - 守卫拒绝（TemplateSafetyError）：去掉固定头后按「；」拆条，每条带 YAML 路径＋行号；
 * - 其余（YAML 语法错、缺 id/name、调试失败摘要）整条一条，行号照常提取。
 */
export function parseTemplateErrors(raw: string): TemplateErrorItem[] {
  const message = (raw || '').trim()
  if (!message) return []
  const idx = message.indexOf(GUARD_HEADER)
  if (idx >= 0) {
    // 头部形如「模板安全守卫拒绝（…原因说明…）： 」——取最后一个全角冒号之后的内容拆条
    const sep = message.indexOf('：', idx)
    const body = sep >= 0 ? message.slice(sep + 1) : message.slice(idx + GUARD_HEADER.length)
    const items = body
      .split('；')
      .map((s) => s.trim())
      .filter(Boolean)
    if (items.length > 0) {
      return items.map((text) => ({ text, line: extractLine(text) }))
    }
  }
  const text = message
    .replace(/^调试失败:\s*/, '')
    .replace(/^Failed to create POC:\s*/, '')
    .replace(/^template:\s*/, '')
    .trim()
  return text ? [{ text, line: extractLine(text) }] : []
}

import type { ChatMsg } from '@/api/chat'

/**
 * 技能信号与选中来源的前端口径（纯函数，不依赖渲染）。
 *
 * 技能按需调用、没有默认技能：技能自带的信号是确定性选择器判断「该不该用这个技能」的唯一依据
 * （docs/UI-DESIGN §6.23）。这里放四件事，技能库抽屉、对话工作台与提交详情共用：
 *   - normalizeSignals / validateSignals：与后端 service/sentinel_skills.go 的 normalizeSignals
 *     同口径（去首尾空白、转小写、去重、丢空项；单项 ≤64 字符、每组 ≤64 项）。表单提交前先在
 *     这里整理并校验，错误就地显示在字段下方，不用等后端 400 再弹 toast；后端仍是最终守门人。
 *   - parseAutoPick / skillAutoPickFromMessages：解析对话 SSE 的 skill.loaded 载荷，以及刷新后
 *     从落库的消息事件里把它还原出来。
 *   - splitMatchedSignals：把命中信号按词信号 / 路径信号分列。
 *   - SKILL_SOURCE_LABELS / skillSourceLabel：选中原因三来源的中文文案（手动指定 / 已按内容
 *     选用 / AI 按意图加载）。三来源随 skill.loaded 事件 payload.source 下发，不落
 *     skill_usage.source——那列记的是调用来源（chat / judge / judge_deep），两个维度别混。
 */

/** 技能「选中原因」三来源（与后端 sentinel_skill_select.go 的常量同口径） */
export type SkillSource = 'explicit' | 'signal' | 'intent'

export const SKILL_SOURCE_LABELS: Record<SkillSource, string> = {
  explicit: '手动指定',
  signal: '已按内容选用',
  intent: 'AI 按意图加载',
}

/** 选中原因 → 中文文案；未知值按显式指定兜底 */
export function skillSourceLabel(source: string | null | undefined): string {
  if (source === 'intent') return SKILL_SOURCE_LABELS.intent
  if (source === 'signal') return SKILL_SOURCE_LABELS.signal
  return SKILL_SOURCE_LABELS.explicit
}

export const MAX_SIGNAL_ITEM_LEN = 64
export const MAX_SIGNAL_ITEM_COUNT = 64

/** 把未知形态（接口返回 / 表单值）收成字符串数组：非数组、null、undefined 一律当空数组 */
export function asStringList(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []
}

/** 与后端同口径的信号整理：去首尾空白、转小写、去重（保留首次出现的顺序）、丢空项。 */
export function normalizeSignals(raw: unknown): string[] {
  const out: string[] = []
  const seen = new Set<string>()
  for (const item of asStringList(raw)) {
    const v = item.trim().toLowerCase()
    if (!v || seen.has(v)) continue
    seen.add(v)
    out.push(v)
  }
  return out
}

/**
 * 校验一组已规范化（normalizeSignals 之后）的信号：合法返回 null，否则返回中文错误。
 * 措辞与后端一致；超长的信号在文案里截断显示，免得一条错误占满抽屉。
 */
export function validateSignals(items: readonly string[], label: string): string | null {
  for (const v of items) {
    const runes = Array.from(v)
    if (runes.length > MAX_SIGNAL_ITEM_LEN) {
      return `${label}「${runes.slice(0, 16).join('')}…」超过 ${MAX_SIGNAL_ITEM_LEN} 个字符`
    }
  }
  if (items.length > MAX_SIGNAL_ITEM_COUNT) {
    return `${label}最多 ${MAX_SIGNAL_ITEM_COUNT} 项（当前 ${items.length} 项）`
  }
  return null
}

/** 一次「非显式选中」的结果：选中的技能、命中的信号与选中原因（signal / intent 二选一） */
export interface SkillAutoPick {
  skill: string
  name: string
  version: string
  matched: string[]
  source: Exclude<SkillSource, 'explicit'>
}

/**
 * 解析 skill.loaded 的载荷（SSE 实时事件与落库后回放的事件同一个结构）。
 * 选中原因（payload.source）优先：explicit（手动指定 / 会话绑定）返回 null——不需要
 * 「为什么选它」的解释；signal（按内容信号）与 intent（AI 经 load_skill 按意图加载）
 * 返回芯片数据。旧事件没有 source 字段，按兼容字段 auto 推断：旧链路 auto=true 只在
 * 词信号命中时出现（等价 signal），auto 缺省即显式指定。旧消息的事件里没有 matched，
 * 按空数组处理——芯片照常显示，只是没有信号可展开。
 */
export function parseAutoPick(payload: unknown): SkillAutoPick | null {
  if (!payload || typeof payload !== 'object') return null
  const p = payload as Record<string, unknown>
  if (typeof p.skill !== 'string' || !p.skill) return null
  let source: SkillSource = 'explicit'
  if (p.source === 'signal' || p.source === 'intent' || p.source === 'explicit') {
    source = p.source
  } else if (p.auto === true) {
    source = 'signal'
  }
  if (source === 'explicit') return null
  return {
    skill: p.skill,
    name: typeof p.name === 'string' && p.name ? p.name : p.skill,
    version: typeof p.version === 'string' ? p.version : '',
    matched: asStringList(p.matched),
    source,
  }
}

/**
 * 刷新或切回会话时，从落库的消息事件里还原最近一次「按内容选用」。
 * 以最后一条带事件的回答为准：它的 skill.loaded 是自动选中就返回，不是（点名 / 会话绑定）
 * 或者根本没有技能事件就返回 null。
 */
export function skillAutoPickFromMessages(messages: readonly ChatMsg[] | null | undefined): SkillAutoPick | null {
  if (!messages) return null
  for (let i = messages.length - 1; i >= 0; i--) {
    const m = messages[i]
    if (m.role !== 'assistant' || !m.events?.length) continue
    for (let j = m.events.length - 1; j >= 0; j--) {
      const ev = m.events[j]
      if (ev.type === 'skill.loaded') return parseAutoPick(ev.payload)
    }
    return null
  }
  return null
}

/**
 * 把命中信号分列：路径组＝该技能 path_signals 里声明的项，其余归词信号。
 * 同一个信号两组都声明过时，命中列表里它会出现两次（词信号在前、路径信号在后），按出现次序各归一组。
 */
export function splitMatchedSignals(
  matched: readonly string[],
  wordSignals: readonly string[] | null | undefined,
  pathSignals: readonly string[] | null | undefined,
): { words: string[]; paths: string[] } {
  const lower = (list: readonly string[] | null | undefined) =>
    new Set(asStringList(list).map((s) => s.trim().toLowerCase()))
  const words = lower(wordSignals)
  const paths = lower(pathSignals)
  const taken = new Set<string>()
  const out = { words: [] as string[], paths: [] as string[] }
  for (const m of matched) {
    if (!m) continue
    const key = m.toLowerCase()
    const inWords = words.has(key)
    // 两组都声明的信号：第一次出现归词信号，之后归路径信号
    const asPath = paths.has(key) && (!inWords || taken.has(key))
    taken.add(key)
    out[asPath ? 'paths' : 'words'].push(m)
  }
  return out
}

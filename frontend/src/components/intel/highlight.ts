// 轻量自绘代码高亮（docs/UI-DESIGN.md §2.5 主题；§11：v1 不新增依赖，
// 多语言需求变大再评估 shiki）。只做逐行静态分词，输出纯文本 token，
// 渲染层按 React 文本节点输出，不做任何 HTML 解释（§9 不可信内容规则）。

export type CodeTokenType =
  | 'plain' // 普通文本 #EDEDED
  | 'comment' // 注释 #6E6E6E 斜体
  | 'string' // 字符串 #C49B5F
  | 'number' // 数字/常量 #0A97C9
  | 'key' // 键名 / HTTP 头名 #00BCFF
  | 'fn' // 方法名 / 状态码 / 布尔 / 关键字 #00D492
  | 'yamlKey' // YAML key #EDCA95
  | 'template' // 模板变量 {{...}} 字 #FFD230 底 #2F2009
  | 'punct' // 标点 #71B3DF

export interface CodeToken {
  text: string
  type: CodeTokenType
}

export type CodeLang = 'yaml' | 'http' | 'json' | 'python' | 'shell' | 'text'

// 行内扫描：模板变量 → 字符串 → 注释 → 数字 → 关键词/布尔 → 标点。
const INLINE_RE =
  /(\{\{[^{}\n]*\}\})|('(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")|((?:#|\/\/)[^\n]*)|(\b\d[\d_]*(?:\.\d+)?\b)|(\b(?:true|false|null|nil|True|False|None|GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|def|class|import|from|return|if|elif|else|for|while|with|try|except|finally|lambda|yield|pass|raise|and|or|not|in|is|async|await|self)\b)|([{}[\]():;,=|>&]+)/g

/** 单行分词；返回的 token 按顺序拼接等于原文 */
export function highlightLine(line: string, lang: CodeLang): CodeToken[] {
  // 1) YAML key：缩进 + 可选列表符 + 键名 + 冒号
  if (lang === 'yaml') {
    const m = line.match(/^(\s*(?:-\s+)?)([A-Za-z_][\w ./-]*?)(:)(\s|$)/)
    if (m) {
      // m[0] 已含尾随空格（若 m[4] 为空格），rest 直接从其末尾减去该空格接续，避免重复
      const rest = line.slice(m[0].length - (m[4] ?? '').length)
      return [
        { text: m[1], type: 'plain' },
        { text: m[2], type: 'yamlKey' },
        { text: ':', type: 'punct' },
        ...scanInline(rest, lang),
      ]
    }
  }

  // 2) HTTP 状态行：HTTP/1.1 200 OK
  if (lang === 'http') {
    const status = line.match(/^(HTTP\/[\d.]+)(\s+)(\d{3})(.*)$/)
    if (status) {
      return [
        { text: status[1], type: 'plain' },
        { text: status[2], type: 'plain' },
        { text: status[3], type: 'fn' },
        ...scanInline(status[4], lang),
      ]
    }
    // 3) HTTP 请求行：GET /path HTTP/1.1 —— URL 段只高亮模板变量（§2.5 / P04）
    const req = line.match(/^([A-Z]+)(\s+)(.*)$/)
    if (req && ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS', 'TRACE', 'CONNECT'].includes(req[1])) {
      return [
        { text: req[1], type: 'fn' },
        { text: req[2], type: 'plain' },
        ...scanTemplateOnly(req[3]),
      ]
    }
    // 4) HTTP 头：Name: value
    const header = line.match(/^([A-Za-z][\w-]*)(:)(.*)$/)
    if (header) {
      return [
        { text: header[1], type: 'key' },
        { text: ':', type: 'punct' },
        ...scanInline(header[3], lang),
      ]
    }
  }

  // 5) JSON key："name": value
  if (lang === 'json') {
    const m = line.match(/^(\s*)("(?:[^"\\]|\\.)*")(:)/)
    if (m) {
      const rest = line.slice(m[0].length)
      return [
        { text: m[1], type: 'plain' },
        { text: m[2], type: 'key' },
        { text: ':', type: 'punct' },
        ...scanInline(rest, lang),
      ]
    }
  }

  return scanInline(line, lang)
}

function pushPlain(tokens: CodeToken[], text: string) {
  if (!text) return
  const last = tokens[tokens.length - 1]
  if (last && last.type === 'plain') last.text += text
  else tokens.push({ text, type: 'plain' })
}

/** URL 段专用：只把 {{...}} 模板变量提出来高亮，其余保持普通文本 */
function scanTemplateOnly(text: string): CodeToken[] {
  const tokens: CodeToken[] = []
  const re = /\{\{[^{}\n]*\}\}/g
  let last = 0
  for (let m = re.exec(text); m; m = re.exec(text)) {
    pushPlain(tokens, text.slice(last, m.index))
    tokens.push({ text: m[0], type: 'template' })
    last = m.index + m[0].length
  }
  pushPlain(tokens, text.slice(last))
  return tokens
}

function scanInline(text: string, lang: CodeLang): CodeToken[] {
  const tokens: CodeToken[] = []
  let last = 0
  INLINE_RE.lastIndex = 0
  for (let m = INLINE_RE.exec(text); m; m = INLINE_RE.exec(text)) {
    pushPlain(tokens, text.slice(last, m.index))
    const [full, tpl, str, comment, num, kw, punct] = m
    if (tpl) tokens.push({ text: tpl, type: 'template' })
    else if (str) tokens.push({ text: str, type: 'string' })
    else if (comment) {
      // http/json 里 // 出现在 URL 值中会被上面的字符串分支先吃掉，
      // 这里兜底按注释处理；yaml/python/shell 的 # 与 // 是真注释。
      tokens.push({ text: comment, type: lang === 'http' || lang === 'json' ? 'plain' : 'comment' })
    } else if (num) tokens.push({ text: num, type: 'number' })
    else if (kw) tokens.push({ text: kw, type: 'fn' })
    else if (punct) tokens.push({ text: punct, type: 'punct' })
    else pushPlain(tokens, full)
    last = m.index + full.length
  }
  pushPlain(tokens, text.slice(last))
  return tokens
}

import { useId, useMemo, useRef, type KeyboardEvent } from 'react'
import { cn } from '@/lib/utils'

export type CodeEditorLanguage = 'json' | 'regex' | 'http' | 'text'

export interface CodeEditorProps {
  /** 受控值：组件不保存文本副本，所有修改都通过 onChange 交还父级。 */
  value: string
  onChange: (value: string) => void
  placeholder?: string
  /** 自动高度下限（行）；内容超过 maxRows 后在编辑器内部滚动。 */
  minRows?: number
  maxRows?: number
  language?: CodeEditorLanguage
  readOnly?: boolean
  className?: string
  id?: string
  ariaLabel?: string
}

interface JsonIssue {
  line: number
  column: number
  message: string
}

interface BracketIssue {
  line: number
  message: string
}

const LINE_HEIGHT = 20
const VERTICAL_PADDING = 16
const MIN_ROWS = 4
const MAX_ROWS = 16

const LANGUAGE_LABEL: Record<CodeEditorLanguage, string> = {
  json: 'JSON',
  regex: 'REGEX',
  http: 'HTTP',
  text: 'TEXT',
}

/**
 * 轻量括号/引号配对检查：忽略字符串字面量里的括号，只做提示，绝不阻断父级提交。
 * 返回 null 表示配对成功。
 */
function checkBrackets(text: string): BracketIssue | null {
  const stack: Array<{ ch: string; line: number }> = []
  const closing: Record<string, string> = { ')': '(', ']': '[', '}': '{' }
  let inString = false
  let quote = ''
  let quoteLine = 1
  let escaped = false
  let line = 1

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]
    if (ch === '\n') line += 1
    if (inString) {
      if (escaped) escaped = false
      else if (ch === '\\') escaped = true
      else if (ch === quote) inString = false
      continue
    }
    if (ch === '"' || ch === "'") {
      inString = true
      quote = ch
      quoteLine = line
      continue
    }
    if (ch === '(' || ch === '[' || ch === '{') {
      stack.push({ ch, line })
      continue
    }
    if (ch === ')' || ch === ']' || ch === '}') {
      const top = stack.pop()
      if (!top || top.ch !== closing[ch]) {
        return { line, message: `第 ${line} 行出现未配对的 “${ch}”` }
      }
    }
  }

  if (inString) return { line: quoteLine, message: `第 ${quoteLine} 行存在未闭合的引号` }
  if (stack.length > 0) {
    const top = stack[stack.length - 1]
    return { line: top.line, message: `第 ${top.line} 行的 “${top.ch}” 未闭合` }
  }
  return null
}

/**
 * JSON 实时校验：始终返回结构化错误，不向父级抛异常。
 * 空内容视为“未填写”（是否必填由父级提交校验决定）。
 */
function analyzeJson(text: string): JsonIssue | null {
  if (!text.trim()) return null
  try {
    JSON.parse(text)
    return null
  } catch (err) {
    const raw = err instanceof Error ? err.message : String(err)
    let line = 1
    let column = 1

    const lineColumn = raw.match(/line (\d+) column (\d+)/i)
    if (lineColumn) {
      line = Number(lineColumn[1])
      column = Number(lineColumn[2])
    } else {
      const position = raw.match(/position (\d+)/i)
      if (position) {
        const pos = Math.min(Math.max(Number(position[1]), 0), text.length)
        const before = text.slice(0, pos)
        line = before.split('\n').length
        column = pos - before.lastIndexOf('\n')
      }
    }

    return {
      line: Number.isFinite(line) && line > 0 ? line : 1,
      column: Number.isFinite(column) && column > 0 ? column : 1,
      message: raw.replace(/\s*\(line \d+ column \d+\)\s*$/i, '').trim() || raw,
    }
  }
}

/**
 * 代码编辑器（无第三方依赖）：固定深色视觉 + 行号 + Tab 两空格 + Esc 失焦。
 * - JSON：实时校验（错误行/列/原因）、错误行号高亮、括号匹配提示、格式化（2 空格缩进）。
 * - regex：仅做括号/引号配对提示（不阻断保存），因为指纹表达式是自定义 DSL，不是 JS 正则。
 * - 长内容超过 maxRows 时在内部滚动，行号 gutter 同步滚动；换行关闭以保持行号对齐。
 */
export function CodeEditor({
  value,
  onChange,
  placeholder,
  minRows = MIN_ROWS,
  maxRows = MAX_ROWS,
  language = 'text',
  readOnly = false,
  className,
  id,
  ariaLabel,
}: CodeEditorProps) {
  const footerId = useId()
  const textareaRef = useRef<HTMLTextAreaElement>(null)
  const gutterInnerRef = useRef<HTMLDivElement>(null)

  const effectiveMin = Math.max(1, Math.floor(minRows))
  const effectiveMax = Math.max(effectiveMin, Math.floor(maxRows))
  const lineCount = Math.max(1, value.split('\n').length)
  const rows = Math.min(effectiveMax, Math.max(effectiveMin, lineCount))
  const height = rows * LINE_HEIGHT + VERTICAL_PADDING

  const jsonIssue = useMemo(() => (language === 'json' ? analyzeJson(value) : null), [language, value])
  const bracketIssue = useMemo(
    () => (language === 'json' || language === 'regex' ? checkBrackets(value) : null),
    [language, value],
  )
  const showBracketHint = language === 'json' || language === 'regex'
  const errorLine =
    language === 'json' ? jsonIssue?.line ?? bracketIssue?.line ?? null : language === 'regex' ? bracketIssue?.line ?? null : null

  const canFormat = language === 'json' && !readOnly && Boolean(value.trim()) && jsonIssue === null

  const handleFormat = () => {
    if (!canFormat) return
    try {
      const formatted = JSON.stringify(JSON.parse(value), null, 2)
      if (formatted !== value) onChange(formatted)
    } catch {
      // 实时校验已经展示错误；格式化按钮在非法 JSON 下禁用，这里兜底保证不向父级抛异常。
    }
  }

  const handleKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.nativeEvent.isComposing) return

    // Esc 只让编辑器失焦，不向上冒泡，避免在弹窗里误关闭编辑弹窗。
    if (e.key === 'Escape') {
      e.preventDefault()
      e.stopPropagation()
      e.currentTarget.blur()
      return
    }

    if (e.key === 'Tab' && !readOnly) {
      e.preventDefault()
      const el = e.currentTarget
      const start = el.selectionStart ?? el.value.length
      const end = el.selectionEnd ?? start
      const nextValue = `${el.value.slice(0, start)}  ${el.value.slice(end)}`
      onChange(nextValue)
      requestAnimationFrame(() => {
        const target = textareaRef.current
        if (target) {
          const caret = start + 2
          target.selectionStart = caret
          target.selectionEnd = caret
        }
      })
    }
  }

  const handleScroll = () => {
    const el = textareaRef.current
    const gutter = gutterInnerRef.current
    if (el && gutter) {
      gutter.style.transform = `translateY(-${el.scrollTop}px)`
    }
  }

  const footerVisible = language === 'json' || (language === 'regex' && bracketIssue !== null)

  return (
    <div
      className={cn(
        'overflow-hidden rounded-lg border border-zinc-700/80 bg-[#0d1117] text-zinc-100 shadow-sm transition-colors focus-within:border-sky-500/70 focus-within:ring-2 focus-within:ring-sky-500/20',
        className,
      )}
    >
      <div className="flex min-h-[28px] flex-wrap items-center gap-x-2 gap-y-1 border-b border-zinc-800 bg-[#11161d] px-3 py-1">
        <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
          {LANGUAGE_LABEL[language]}
        </span>
        {readOnly && (
          <span className="rounded bg-zinc-800 px-1.5 py-px text-[10px] text-zinc-400">只读</span>
        )}
        <div className="ml-auto flex items-center gap-2">
          {showBracketHint && value.trim() !== '' && (
            <span
              className={cn(
                'font-mono text-[11px] leading-4',
                bracketIssue ? 'text-amber-400' : 'text-emerald-400/90',
              )}
              title={bracketIssue ? bracketIssue.message : '圆括号、方括号、花括号均已配对（忽略引号内内容）'}
            >
              {bracketIssue ? '⚠ 括号未配对' : '✓ 括号匹配'}
            </span>
          )}
          {language === 'json' && (
            <button
              type="button"
              onClick={handleFormat}
              disabled={!canFormat}
              title={
                readOnly
                  ? '只读模式下不可格式化'
                  : jsonIssue
                    ? '修正 JSON 语法错误后才能格式化'
                    : value.trim()
                      ? '按 2 空格缩进格式化 JSON'
                      : '内容为空时无需格式化'
              }
              className="rounded border border-zinc-700 px-2 py-0.5 text-[11px] font-medium leading-4 text-zinc-300 transition-colors hover:border-sky-500/70 hover:text-sky-300 disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:border-zinc-700 disabled:hover:text-zinc-300"
            >
              格式化
            </button>
          )}
        </div>
      </div>

      <div className="flex">
        <div
          aria-hidden="true"
          className="shrink-0 select-none overflow-hidden border-r border-zinc-800 bg-[#090d12] py-2 pl-2.5 pr-2 text-right font-mono text-[12px] leading-5 text-zinc-600"
          style={{ height }}
        >
          <div ref={gutterInnerRef} className="will-change-transform">
            {Array.from({ length: lineCount }, (_, i) => {
              const n = i + 1
              const isErrorLine = errorLine === n
              return (
                <div
                  key={n}
                  className={cn(
                    'h-5 tabular-nums',
                    isErrorLine && 'bg-red-500/25 font-semibold text-red-300',
                  )}
                >
                  {n}
                </div>
              )
            })}
          </div>
        </div>

        <textarea
          ref={textareaRef}
          id={id}
          aria-label={ariaLabel}
          aria-invalid={language === 'json' ? jsonIssue !== null : undefined}
          aria-describedby={footerVisible ? footerId : undefined}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          onKeyDown={handleKeyDown}
          onScroll={handleScroll}
          placeholder={placeholder}
          readOnly={readOnly}
          spellCheck={false}
          autoCapitalize="off"
          autoCorrect="off"
          wrap="off"
          style={{ height }}
          className="block min-w-0 flex-1 resize-none overflow-auto whitespace-pre bg-transparent px-3 py-2 font-mono text-[13px] leading-5 text-zinc-100 caret-sky-400 outline-none placeholder:text-zinc-600 selection:bg-sky-500/40"
        />
      </div>

      {footerVisible && (
        <div
          id={footerId}
          aria-live="polite"
          className={cn(
            'flex items-start gap-1.5 border-t px-3 py-1.5 text-[11px] leading-4',
            language === 'json'
              ? jsonIssue
                ? 'border-red-900/60 bg-red-950/40 text-red-300'
                : value.trim()
                  ? 'border-zinc-800 bg-[#0b1016] text-emerald-400/90'
                  : 'border-zinc-800 bg-[#0b1016] text-zinc-500'
              : 'border-amber-900/50 bg-amber-950/30 text-amber-300',
          )}
        >
          {language === 'json' ? (
            jsonIssue ? (
              <>
                <span aria-hidden="true">✕</span>
                <span className="break-all">
                  第 {jsonIssue.line} 行，第 {jsonIssue.column} 列：{jsonIssue.message}
                </span>
              </>
            ) : value.trim() ? (
              <>
                <span aria-hidden="true">✓</span>
                <span>JSON 语法有效，可直接保存</span>
              </>
            ) : (
              <span>JSON 实时校验已开启；留空表示不启用条件树</span>
            )
          ) : (
            <>
              <span aria-hidden="true">⚠</span>
              <span className="break-all">括号提示：{bracketIssue?.message}（仅提示，不阻止保存）</span>
            </>
          )}
        </div>
      )}
    </div>
  )
}

export default CodeEditor

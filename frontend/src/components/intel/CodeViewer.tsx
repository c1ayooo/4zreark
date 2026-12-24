import { useMemo, useState, type ReactNode } from 'react'
import { Check, Copy, FileCode, WrapText } from 'lucide-react'
import { cn } from '@/lib/utils'
import { copyText } from './types'
import { highlightLine, type CodeLang, type CodeTokenType } from './highlight'

// 代码查看器（UI-DESIGN §5.10）：工具条（文件名/标签/元信息/动作）→ 代码区
// （底 bg.page、行号栏 36px、§2.5 高亮）→ 可选底部命令条（footer 传 CommandBar）。
// 默认软换行，可切「单行滚动」；纯只读、按文本节点渲染，不做 HTML 解释（§9）。
// 高亮为轻量自绘（highlight.ts），v1 不引第三方依赖。

const TOKEN_CLASS: Record<CodeTokenType, string> = {
  plain: 'text-hl-text',
  comment: 'text-hl-comment italic',
  string: 'text-hl-string',
  number: 'text-hl-num',
  key: 'text-hl-key',
  fn: 'text-hl-fn',
  yamlKey: 'text-hl-yaml',
  template: 'rounded-sm bg-hl-markbg text-hl-mark',
  punct: 'text-hl-punct',
}

interface CodeViewerProps {
  filename?: string
  /** 决定高亮规则（§2.5）；text 只保留模板变量/注释/字符串等通用着色 */
  language?: CodeLang
  /** 工具条中文件名后的状态徽标（Tag：Nuclei YAML、严格校验通过…） */
  badges?: ReactNode
  /** 工具条下方的元信息芯片行（大小、AI 评分等） */
  meta?: ReactNode
  code: string
  /** 默认软换行（§5.10） */
  defaultWrap?: boolean
  /** 是否显示「单行滚动」切换按钮，默认显示 */
  wrapToggle?: boolean
  /** 工具条右侧追加动作（下载、完整源码…），复制按钮由组件自带 */
  actions?: ReactNode
  /** 底部命令条（一般传 <CommandBar />） */
  footer?: ReactNode
  /** 需要绿底标记命中的子串（marker 值等；§2.5 marker 命中） */
  marks?: string[]
  /** 代码区最大高度（像素），超出滚动；不传则按内容展开 */
  maxHeight?: number
  /** 显示行号，默认显示 */
  lineNumbers?: boolean
  className?: string
}

export default function CodeViewer({
  filename,
  language = 'text',
  badges,
  meta,
  code,
  defaultWrap = true,
  wrapToggle = true,
  actions,
  footer,
  marks,
  maxHeight,
  lineNumbers = true,
  className,
}: CodeViewerProps) {
  const [wrap, setWrap] = useState(defaultWrap)
  const [copied, setCopied] = useState(false)

  const lines = useMemo(() => {
    const raw = code.split('\n')
    // 末尾空行只影响行数，不渲染
    if (raw.length > 1 && raw[raw.length - 1] === '') raw.pop()
    return raw
  }, [code])

  /** 按 marks 子串把一行切成命中/未命中段，命中段整段以 marker 样式渲染（§2.5） */
  const lineSegments = useMemo(() => {
    const list = (marks ?? []).filter((mk) => mk.length > 0)
    if (list.length === 0) return null
    return lines.map((line) => {
      const segments: Array<{ text: string; hit: boolean }> = []
      let rest = line
      while (rest.length > 0) {
        let earliest: { idx: number; len: number } | null = null
        for (const mk of list) {
          const idx = rest.indexOf(mk)
          if (idx >= 0 && (earliest === null || idx < earliest.idx)) {
            earliest = { idx, len: mk.length }
          }
        }
        if (!earliest) {
          segments.push({ text: rest, hit: false })
          break
        }
        if (earliest.idx > 0) segments.push({ text: rest.slice(0, earliest.idx), hit: false })
        segments.push({ text: rest.slice(earliest.idx, earliest.idx + earliest.len), hit: true })
        rest = rest.slice(earliest.idx + earliest.len)
      }
      return segments.length > 0 ? segments : [{ text: line, hit: false }]
    })
  }, [lines, marks])

  const onCopy = async () => {
    if (await copyText(code)) {
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1500)
    }
  }

  return (
    <div className={cn('overflow-hidden rounded-card border border-line bg-s1', className)}>
      {/* 工具条：底 surface.2、底边 1px line.soft（§5.6 内嵌工具条） */}
      <div className="flex min-h-11 flex-wrap items-center gap-2 border-b border-line-soft bg-s2 px-3 py-1.5">
        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
          <FileCode className="h-4 w-4 shrink-0 text-ink-4" />
          {filename && (
            <span className="truncate font-mono text-[13px] font-semibold text-ink-1" title={filename}>
              {filename}
            </span>
          )}
          {badges}
        </div>
        <div className="flex shrink-0 items-center gap-1.5">
          {wrapToggle && (
            <button
              type="button"
              onClick={() => setWrap((w) => !w)}
              aria-pressed={wrap}
              className="inline-flex h-7 items-center gap-1 rounded-ctl px-2 text-xs text-ink-4 transition-colors hover:bg-s4 hover:text-ink-2"
            >
              <WrapText className="h-3.5 w-3.5" />
              {wrap ? '软换行' : '单行滚动'}
            </button>
          )}
          <button
            type="button"
            onClick={onCopy}
            className="inline-flex h-7 items-center gap-1 rounded-ctl border border-line bg-s1 px-2 text-xs text-ink-3 transition-colors hover:bg-s4"
          >
            {copied ? <Check className="h-3.5 w-3.5 text-ok" /> : <Copy className="h-3.5 w-3.5" />}
            {copied ? '已复制' : '复制代码'}
          </button>
          {actions}
        </div>
      </div>

      {/* 元信息芯片行 */}
      {meta && (
        <div className="flex flex-wrap items-center gap-2 border-b border-line-soft bg-s2 px-3 py-1.5">
          {meta}
        </div>
      )}

      {/* 代码区：底 bg.page，行号栏 36px（右边 1px line），行号 #6C6C6C 右对齐 */}
      <div className="overflow-auto bg-page" style={maxHeight ? { maxHeight } : undefined}>
        <table className="w-full border-collapse font-mono text-[12.5px]">
          <tbody>
            {lines.map((line, i) => {
              // 有 marks 时按段渲染（命中段不参与分词），否则整行分词
              const renderRow = () => {
                const segments = lineSegments?.[i]
                if (!segments) {
                  const tokens = highlightLine(line, language)
                  if (tokens.length === 0) return '\u00A0'
                  return tokens.map((tk, j) => (
                    <span key={j} className={TOKEN_CLASS[tk.type]}>
                      {tk.text}
                    </span>
                  ))
                }
                return segments.map((seg, j) =>
                  seg.hit ? (
                    <span
                      key={j}
                      className="rounded-sm bg-ok-tag-bg px-0.5 text-ok underline decoration-ok/50 underline-offset-2"
                    >
                      {seg.text}
                    </span>
                  ) : (
                    highlightLine(seg.text, language).map((tk, k) => (
                      <span key={`${j}-${k}`} className={TOKEN_CLASS[tk.type]}>
                        {tk.text}
                      </span>
                    ))
                  )
                )
              }
              return (
                <tr key={i} className="align-top">
                  {lineNumbers && (
                    <td className="w-9 select-none border-r border-line bg-page pr-2 text-right text-[12px] leading-5 text-hl-lno">
                      {i + 1}
                    </td>
                  )}
                  <td
                    className={cn(
                      'py-0 pl-3 pr-3 text-hl-text',
                      wrap ? 'whitespace-pre-wrap break-all leading-5' : 'whitespace-pre leading-5'
                    )}
                  >
                    {renderRow()}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>

      {footer}
    </div>
  )
}

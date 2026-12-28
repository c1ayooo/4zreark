import { useEffect, useMemo, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { AlertTriangle, Check, Copy, ExternalLink, FileCode, Loader2 } from 'lucide-react'
import { Button, Skeleton, Tag, Tooltip } from 'antd'
import { githubMonitorApi, type GitHubFinding } from '@/api/githubMonitor'
import { copyText } from '@/components/intel/types'
import { safeExternalURL } from '@/lib/safeUrl'
import { cn } from '@/lib/utils'

// GitHub 泄露代码阅读器（UI-DESIGN §6.17，CodeViewer §5.10 变体）：
// 内容来自 GET /github-leaks/findings/:fid/content——后端按 blob_sha 取原文并整体脱敏，
// 命中值与其余可识别凭据形态一律为 <redacted:...>，明文不出 API（安全审计 H4 / 硬规则 6）。
// 三类高亮（§6.17 图例，沿用 §2.2 语义色，不新增令牌）：
//   命中关键词（warn 琥珀）｜疑似密钥（poison 红，即 <redacted:...> 占位）｜网络资产（info 蓝：URL/域名/IP）。
// 代码一律按文本节点分词渲染，禁用 dangerouslySetInnerHTML（§9.2）；v1 不引高亮依赖。

type SegKind = 'plain' | 'keyword' | 'secret' | 'net'

interface Seg {
  text: string
  kind: SegKind
}

const SEG_CLASS: Record<SegKind, string> = {
  plain: '',
  // warn 琥珀（命中关键词）
  keyword: 'rounded-sm bg-epss-bg px-0.5 text-warn-text underline decoration-warn/50 underline-offset-2',
  // poison 红（疑似密钥：<redacted:...> 占位符）
  secret: 'rounded-sm bg-poison-bg px-0.5 text-poison-text',
  // info 蓝（URL / 域名 / IP）
  net: 'rounded-sm bg-info-bg px-0.5 text-info',
}

/** 疑似密钥占位（后端 maskOtherSecrets 产物，如 <redacted:aws_access_key>） */
const SECRET_RE = /<redacted:[^>]*>/g
const URL_RE = /https?:\/\/[^\s"'`<>]+/gi
const IPV4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g
/** 裸域名：至少两段、顶级域取常用集，避免把 config.yaml 之类文件名当域名 */
const DOMAIN_RE =
  /(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+(?:com|net|org|io|cn|dev|app|xyz|info|me|cc|co|top|site|online|tech|cloud|gov|edu|ai|tv|sh|so|ru|jp|kr|de|uk|fr|hk|tw)\b/g

const KIND_PRIORITY: Record<Exclude<SegKind, 'plain'>, number> = { secret: 0, keyword: 1, net: 2 }

/** 把一行切成 高亮/普通 段。关键词按字面匹配；其余按正则。重叠时先出现者优先、同级密钥占位最高。 */
function segmentLine(line: string, keywords: string[]): Seg[] {
  if (!line) return []
  type Cand = { start: number; end: number; kind: Exclude<SegKind, 'plain'> }
  const cands: Cand[] = []
  for (const kw of keywords) {
    let idx = line.indexOf(kw)
    while (idx >= 0) {
      cands.push({ start: idx, end: idx + kw.length, kind: 'keyword' })
      idx = line.indexOf(kw, idx + kw.length)
    }
  }
  for (const [re, kind] of [
    [SECRET_RE, 'secret'],
    [URL_RE, 'net'],
    [IPV4_RE, 'net'],
    [DOMAIN_RE, 'net'],
  ] as const) {
    re.lastIndex = 0
    let m = re.exec(line)
    while (m) {
      let end = m.index + m[0].length
      // URL 的字符类会吞进尾部标点，回退之
      while (end > m.index + 1 && /[.,;:)\]]/.test(line[end - 1])) end--
      if (end > m.index + 1) cands.push({ start: m.index, end, kind })
      m = re.exec(line)
    }
  }
  cands.sort(
    (a, b) =>
      a.start - b.start ||
      KIND_PRIORITY[a.kind] - KIND_PRIORITY[b.kind] ||
      b.end - b.start - (a.end - a.start),
  )
  const segs: Seg[] = []
  let pos = 0
  for (const c of cands) {
    if (c.end <= pos) continue
    if (c.start > pos) segs.push({ text: line.slice(pos, c.start), kind: 'plain' })
    segs.push({ text: line.slice(c.start, c.end), kind: c.kind })
    pos = c.end
  }
  if (pos < line.length) segs.push({ text: line.slice(pos), kind: 'plain' })
  return segs.length > 0 ? segs : [{ text: line, kind: 'plain' }]
}

interface CodeReaderProps {
  finding: GitHubFinding
  /** 代码区最大高度（像素或 CSS 长度），默认按内容展开 */
  maxHeight?: number | string
  className?: string
}

export default function CodeReader({ finding, maxHeight, className }: CodeReaderProps) {
  const [copied, setCopied] = useState(false)
  const hitRowRef = useRef<HTMLTableRowElement | null>(null)

  const contentQuery = useQuery({
    queryKey: ['github-leak-finding-content', finding.id],
    queryFn: () => githubMonitorApi.findingContent(finding.id),
    // 原文按 blob_sha 内容寻址，命中会话内不重复拉取
    staleTime: 5 * 60 * 1000,
    retry: false,
  })

  const content = contentQuery.data?.data
  const lines = useMemo(() => {
    const raw = (content?.content ?? '').split('\n')
    if (raw.length > 1 && raw[raw.length - 1] === '') raw.pop()
    return raw
  }, [content?.content])

  const keywords = useMemo(
    () => Array.from(new Set([finding.keyword, finding.secret_key ?? ''].filter((k) => k.length > 0))),
    [finding.keyword, finding.secret_key],
  )

  // 载入后滚动定位命中行（§6.17 行号锚点）
  useEffect(() => {
    if (content && hitRowRef.current) {
      hitRowRef.current.scrollIntoView({ block: 'center' })
    }
  }, [content])

  const onCopy = async () => {
    // 复制的是脱敏文本（内容本身就是脱敏后的），明文无处可复制
    if (await copyText(content?.content ?? '')) {
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1500)
    }
  }

  const fileUrl = safeExternalURL(content?.html_url ?? finding.html_url)

  if (contentQuery.isLoading) {
    return (
      <div className={cn('space-y-2 p-4', className)}>
        <Skeleton active paragraph={{ rows: 6 }} />
      </div>
    )
  }

  if (contentQuery.isError || !content) {
    const err = contentQuery.error as { message?: string } | null
    return (
      <div className={cn('space-y-2 p-6 text-sm', className)}>
        <div className="flex items-center gap-2 text-destructive">
          <AlertTriangle className="size-4" />
          原文读取失败
        </div>
        <p className="text-xs text-muted-foreground">{err?.message || '内容接口异常'}。</p>
        <Button size="small" onClick={() => contentQuery.refetch()}>
          重试
        </Button>
      </div>
    )
  }

  return (
    <div className={cn('overflow-hidden rounded-card border border-line bg-s1', className)}>
      {/* 工具条（§5.10）：文件名等宽粗体 + 状态徽标 + 右侧动作 */}
      <div className="flex min-h-11 flex-wrap items-center gap-2 border-b border-line-soft bg-s2 px-3 py-1.5">
        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
          <FileCode className="h-4 w-4 shrink-0 text-ink-4" />
          <Tooltip title={`${content.repository}/${content.path}${content.line ? ':' + content.line : ''}`}>
            <span className="truncate font-mono text-[13px] font-semibold text-ink-1">
              {content.path || content.repository}
              {content.line ? <span className="font-normal text-ink-4">:{content.line}</span> : null}
            </span>
          </Tooltip>
          <Tag className="m-0">{content.secret_type}</Tag>
          {content.truncated && (
            <Tooltip title="原文超出 64KB 检测窗口，仅返回前 64KB">
              <Tag color="warning" className="m-0">
                已截断
              </Tag>
            </Tooltip>
          )}
          {content.matched ? (
            <Tag color="success" className="m-0">
              复检命中
            </Tag>
          ) : (
            <Tooltip title="原文已变化或命中行不在返回窗口内，指纹未复检到——线索可能过期">
              <Tag color="warning" className="m-0">
                未复检到
              </Tag>
            </Tooltip>
          )}
        </div>
        <div className="flex shrink-0 items-center gap-1.5">
          <button
            type="button"
            onClick={onCopy}
            className="inline-flex h-7 items-center gap-1 rounded-ctl border border-line bg-s1 px-2 text-xs text-ink-3 transition-colors hover:bg-s4"
          >
            {copied ? <Check className="h-3.5 w-3.5 text-ok" /> : <Copy className="h-3.5 w-3.5" />}
            {copied ? '已复制' : '复制片段'}
          </button>
          {fileUrl && (
            <a
              href={fileUrl}
              target="_blank"
              rel="noreferrer"
              className="inline-flex h-7 items-center gap-1 rounded-ctl border border-line bg-s1 px-2 text-xs text-ink-3 transition-colors hover:bg-s4"
            >
              <ExternalLink className="h-3.5 w-3.5" />
              打开原文
            </a>
          )}
        </div>
      </div>

      {/* 三类高亮图例（§6.17：图例芯片行在查看器工具条下缘） */}
      <div className="flex flex-wrap items-center gap-3 border-b border-line-soft bg-s2 px-3 py-1.5 text-[11px] text-ink-4">
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2.5 rounded-sm bg-epss-bg ring-1 ring-warn/60" />
          <span className="text-warn-text">命中关键词</span>
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2.5 rounded-sm bg-poison-bg ring-1 ring-poison/70" />
          <span className="text-poison-text">疑似密钥</span>
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2.5 rounded-sm bg-info-bg ring-1 ring-info-border" />
          <span className="text-info">网络资产</span>
        </span>
        <span className="ml-auto inline-flex items-center gap-1 text-ink-5">
          明文密钥已脱敏为 <code className="font-mono text-ink-4">&lt;redacted:类型&gt;</code>
        </span>
      </div>

      {/* 代码区：底 bg.page，行号栏 36px 右对齐；命中行表面步进 + 左缘标记 */}
      <div className="overflow-auto bg-page" style={maxHeight ? { maxHeight } : undefined}>
        <table className="w-full border-collapse font-mono text-[12.5px]">
          <tbody>
            {lines.map((line, i) => {
              const isHit = i + 1 === content.line
              const segs = segmentLine(line, keywords)
              return (
                <tr key={i} ref={isHit ? hitRowRef : undefined} className={cn('align-top', isHit && 'bg-s3')}>
                  <td
                    className={cn(
                      'w-9 select-none border-r border-line bg-page pr-2 text-right text-[12px] leading-5 text-hl-lno',
                      isHit && 'bg-s3 text-ink-3',
                    )}
                  >
                    {i + 1}
                  </td>
                  <td
                    className={cn(
                      'py-0 pl-3 pr-3 text-hl-text',
                      'whitespace-pre-wrap break-all leading-5',
                      isHit && 'border-l-2 border-l-warn',
                    )}
                  >
                    {segs.map((seg, j) =>
                      seg.kind === 'plain' ? (
                        <span key={j}>{seg.text}</span>
                      ) : (
                        <span key={j} className={SEG_CLASS[seg.kind]}>
                          {seg.text}
                        </span>
                      ),
                    )}
                    {line === '' && '\u00A0'}
                  </td>
                </tr>
              )
            })}
            {lines.length === 0 && (
              <tr>
                <td colSpan={2} className="px-3 py-6 text-center text-xs text-ink-5">
                  <Loader2 className="mr-1 inline size-3.5" />
                  原文内容为空
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}

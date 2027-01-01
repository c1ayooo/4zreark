import { useMemo, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Alert, Button, Collapse, Segmented } from 'antd'
import type { InputRef } from 'antd'
import { CheckCircle2, Copy, Download, FileText, KeyRound, Wrench } from 'lucide-react'

import { mcpApi, McpHttpError } from '@/api/mcp'
import { mcpGovernanceApi } from '@/api/mcpGovernance'
import { MCP_SCOPE_GROUPS, scopeGroup } from '@/api/apiKeys'
import PlaygroundPanel from '@/components/mcp/PlaygroundPanel'
import { describeHttpError, describeNetworkError, retrySecondsOf } from '@/components/mcp/playground'
import { CodeViewer, copyText, SectionCard, Tag } from '@/components/intel'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'
import { displayToolName } from '@/lib/toolNames'

// 接入页签（docs/UI-DESIGN.md §6.8）：端点卡 → 客户端配置片段 → 引导行 → SKILL 行 →
// 只读试跑台 → 工具目录。片段里的密钥一律 <YOUR_API_KEY> 占位，永不包含真实密钥（§9.5）。

type SnippetClient = 'generic' | 'cursor' | 'claude'

const SNIPPET_CLIENTS: { value: SnippetClient; label: string; filename: string }[] = [
  { value: 'generic', label: '通用', filename: 'mcp.json' },
  { value: 'cursor', label: 'Cursor', filename: '~/.cursor/mcp.json' },
  { value: 'claude', label: 'Claude Code', filename: '~/.mcp.json' },
]

function snippetJson(endpoint: string, client: SnippetClient): string {
  const server =
    client === 'claude'
      ? { type: 'http', url: endpoint, headers: { Authorization: 'Bearer <YOUR_API_KEY>' } }
      : { url: endpoint, headers: { Authorization: 'Bearer <YOUR_API_KEY>' } }
  return JSON.stringify({ mcpServers: { '4zreark': server } }, null, 2)
}

export default function AccessTab() {
  const { toast } = useToast()
  const [client, setClient] = useState<SnippetClient>('generic')
  // 试跑台与「下载 SKILL」共用的 API Key 明文：只留在这个页签组件的内存里，
  // 切走页签即卸载清空；不进 URL / localStorage / zustand（硬规则 6）。
  const [apiKey, setApiKey] = useState('')
  const keyInputRef = useRef<InputRef>(null)
  const [downloading, setDownloading] = useState(false)

  const endpoint = useMemo(
    () => (typeof window === 'undefined' ? '/api/mcp' : `${window.location.origin}/api/mcp`),
    [],
  )

  // 工具目录与「安全策略」页签共用同一查询缓存（queryKey 同 MCPGovernancePanel）
  const overview = useQuery({ queryKey: ['mcp-governance'], queryFn: mcpGovernanceApi.overview })
  const tools = overview.data?.data?.tools ?? []

  const code = useMemo(() => snippetJson(endpoint, client), [endpoint, client])
  const activeSnippet = SNIPPET_CLIENTS.find((c) => c.value === client)

  const copyWith = (text: string, done: string) => async () => {
    const ok = await copyText(text)
    toast(
      ok ? { title: done } : { title: '复制失败，请手动选择文本', variant: 'destructive' },
    )
  }

  // 按 scope 组折叠；工具取第一个必选 scope 的组，无 scope 归「其它」。
  // 依赖用 overview.data（react-query 缓存内引用稳定），不用每次渲染重建的 tools。
  const grouped = useMemo(() => {
    const list = overview.data?.data?.tools ?? []
    const byGroup = new Map<string, typeof list>()
    for (const t of list) {
      const first = t.scopes?.[0] ?? t.any_scopes?.[0]
      const g = first ? scopeGroup(first) : '其它'
      const bucket = byGroup.get(g) ?? []
      bucket.push(t)
      byGroup.set(g, bucket)
    }
    const ordered = [...MCP_SCOPE_GROUPS.filter((g) => byGroup.has(g))]
    if (byGroup.has('其它')) ordered.push('其它')
    return ordered.map((g) => ({ group: g, items: byGroup.get(g) ?? [] }))
  }, [overview.data])

  // GET /api/mcp/skill.md 与 MCP 端点同一套 API Key 鉴权；明文 Key 平台无从代取
  // （只在创建时显示一次），所以由管理员填进试跑台，这里直接用。
  const onDownloadSkill = async () => {
    if (!apiKey.trim()) {
      toast({
        title: '下载 SKILL.md 需要 API Key',
        description: '在下方试跑台填入后重试',
        variant: 'destructive',
      })
      keyInputRef.current?.input?.scrollIntoView({ block: 'center' })
      keyInputRef.current?.focus({ cursor: 'end' })
      return
    }
    setDownloading(true)
    try {
      await mcpApi.downloadSkill(apiKey)
    } catch (e) {
      // 429 的冷却秒数：Retry-After 跨源读不到时，从服务端文案里取（见 playground.ts retrySecondsOf）
      const hint =
        e instanceof McpHttpError
          ? describeHttpError(
              e.status,
              e.message,
              e.status === 429 ? retrySecondsOf(e.retryAfter, e.message) || null : e.retryAfter,
            )
          : describeNetworkError(e)
      toast({ title: hint.title, description: hint.detail, variant: 'destructive' })
    } finally {
      setDownloading(false)
    }
  }

  return (
    <div className="space-y-4">
      <SectionCard
        title="MCP 端点（Streamable HTTP）"
        icon={CheckCircle2}
        extra={
          <Button
            size="small"
            onClick={copyWith(endpoint, '已复制到剪贴板')}
            icon={<Copy className="h-3.5 w-3.5" />}
          >
            复制
          </Button>
        }
      >
        <code className="bg-muted block break-all rounded px-2 py-1.5 font-mono text-xs">
          {endpoint}
        </code>
        <p className="text-muted-foreground mt-3 text-xs">
          鉴权：<code className="font-mono">Authorization: Bearer zr_…</code>
          ，或 <code className="font-mono">X-API-Key: zr_…</code>
          （API Key 前缀 <code className="font-mono">zr_</code>，在「密钥」页签签发）。
        </p>
      </SectionCard>

      <SectionCard
        title="客户端配置片段"
        extra={
          <div className="flex items-center gap-2">
            <Segmented
              size="small"
              value={client}
              onChange={(v) => setClient(v as SnippetClient)}
              options={SNIPPET_CLIENTS.map((c) => ({ value: c.value, label: c.label }))}
            />
            <Button size="small" onClick={copyWith(code, '配置片段已复制')} icon={<Copy className="h-3.5 w-3.5" />}>
              复制片段
            </Button>
          </div>
        }
      >
        <CodeViewer
          filename={activeSnippet?.filename}
          language="json"
          code={code}
          lineNumbers={false}
        />
      </SectionCard>

      <p className="flex items-center gap-1.5 text-xs text-ink-4">
        <KeyRound className="h-3.5 w-3.5" />
        先在「密钥」页签创建 API Key（前缀 <code className="font-mono">zr_</code>
        ），再把端点与密钥填进客户端。
      </p>

      <div className="flex flex-wrap items-center gap-x-3 gap-y-2 text-xs text-ink-4">
        <FileText className="h-3.5 w-3.5 shrink-0" />
        <span className="min-w-0 flex-1">SKILL.md 是给外部 agent 的使用手册，按工具目录生成、随工具自动更新</span>
        <Button
          size="small"
          loading={downloading}
          onClick={onDownloadSkill}
          icon={<Download className="h-3.5 w-3.5" />}
        >
          下载 SKILL
        </Button>
      </div>

      <PlaygroundPanel
        apiKey={apiKey}
        onApiKeyChange={setApiKey}
        catalogTools={tools}
        keyInputRef={keyInputRef}
      />

      <SectionCard
        title="工具目录"
        icon={Wrench}
        subtitle={`${tools.length} 个工具 · 启停在「安全策略」页签`}
        flush
      >
        {overview.isLoading ? (
          <div className="px-4 pb-4 text-xs text-ink-5">加载中…</div>
        ) : overview.isError ? (
          <div className="px-4 pb-4">
            <Alert
              type="error"
              showIcon
              message="工具目录读取失败"
              description={getErrorMessage(overview.error, '读取失败')}
              action={
                <Button size="small" onClick={() => overview.refetch()}>
                  重试
                </Button>
              }
            />
          </div>
        ) : tools.length === 0 ? (
          // 加载 / 错误 / 空三态显式处理（§5.17）：治理面可能整体关闭 MCP，
          // 此时 Collapse 渲染零项只剩空卡壳，给明确文案而不是留白
          <div className="px-4 pb-4 text-xs text-ink-5">
            治理面未返回任何工具——检查 MCP 总闸（系统设置 → MCP 接入）是否开启。
          </div>
        ) : (
          <div className="px-4 pb-4">
            <Collapse
              items={grouped.map(({ group, items }) => ({
                key: group,
                label: (
                  <span className="flex items-center gap-2 text-sm">
                    {group}
                    <Tag>{items.length}</Tag>
                  </span>
                ),
                children: (
                  <div className="space-y-3">
                    {items.map((t) => (
                      <div key={t.name} className="flex flex-col gap-0.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-medium">{t.title || t.name}</span>
                          <code className="font-mono text-xs text-ink-5">{displayToolName(t.name)}</code>
                          {t.write && <Tag tone="red">写</Tag>}
                        </div>
                        <p className="text-xs leading-5 text-ink-4">{t.description}</p>
                      </div>
                    ))}
                  </div>
                ),
              }))}
            />
          </div>
        )}
      </SectionCard>
    </div>
  )
}

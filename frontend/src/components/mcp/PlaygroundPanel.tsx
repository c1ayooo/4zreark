import { useEffect, useMemo, useRef, useState, type ReactNode, type RefObject } from 'react'
import { Alert, Button, Input, InputNumber, Segmented, Select } from 'antd'
import type { InputRef } from 'antd'
import { FlaskConical, Play } from 'lucide-react'

import { mcpApi } from '@/api/mcp'
import type { MCPGovernanceTool } from '@/api/mcpGovernance'
import EmptyState from '@/components/common/EmptyState'
import { CodeViewer, SectionCard, Tag } from '@/components/intel'
import { useToast } from '@/components/ui/use-toast'
import { displayToolName } from '@/lib/toolNames'
import {
  PLAYGROUND_TOOLS,
  buildArguments,
  defaultValues,
  describeNetworkError,
  describeRpcError,
  interpretCallResponse,
  isPlaygroundTool,
  isRpcResponse,
  isToolReadOnly,
  missingRequired,
  parseToolList,
  schemaFields,
  transportHint,
  type CallHint,
  type FieldValues,
  type McpToolInfo,
  type SchemaField,
} from './playground'

// 只读试跑台（docs/UI-DESIGN.md §6.8）：管理员用一把 API Key 在页面里直接调只读工具，
// 验证 Key 与工具是否可用、看返回长什么样。白名单、表单换算与错误归类都在 ./playground.ts。
// Key 只存在页签组件的内存里（父组件 AccessTab 持有），不进 URL / localStorage / zustand。
// 请求走 api/mcp.ts 的独立 fetch：全局 axios 实例遇 401 会清登录态，不能拿它打 /api/mcp。

/** 结果区最多渲染的行数：CodeViewer 逐行渲染，get_asset 这类大结果会把 DOM 撑爆 */
const MAX_LINES = 2000

type Connection =
  | { state: 'idle' }
  | { state: 'connecting' }
  | { state: 'ok'; tools: McpToolInfo[] }
  | { state: 'error'; hint: CallHint }

interface RunView {
  tool: string
  request: unknown
  response: unknown
  hint: CallHint | null
  meta: string
}

type ResultTab = 'response' | 'request'

interface PlaygroundPanelProps {
  /** 管理员填入的 API Key 明文；只存在页签组件的内存里，刷新即清（硬规则 6） */
  apiKey: string
  onApiKeyChange: (next: string) => void
  /** 「工具目录」卡同一份工具元数据：连接前先用它给下拉补标题 */
  catalogTools: MCPGovernanceTool[]
  /** API Key 输入框；页签内的「下载 SKILL」缺 Key 时把焦点送回来 */
  keyInputRef?: RefObject<InputRef>
}

export default function PlaygroundPanel({
  apiKey,
  onApiKeyChange,
  catalogTools,
  keyInputRef,
}: PlaygroundPanelProps) {
  const { toast } = useToast()
  const [conn, setConn] = useState<Connection>({ state: 'idle' })
  const [toolName, setToolName] = useState<string>(PLAYGROUND_TOOLS[0])
  // 各工具的表单值分开存，切走再切回来不丢
  const [valuesByTool, setValuesByTool] = useState<Record<string, FieldValues>>({})
  const [running, setRunning] = useState(false)
  // 429 后的冷却秒数（Retry-After），期间禁用「执行」
  const [cooldown, setCooldown] = useState(0)
  const [runView, setRunView] = useState<RunView | null>(null)
  const [tab, setTab] = useState<ResultTab>('response')
  const nextId = useRef(1)
  // 当前输入框里的 Key。连接 / 执行在途中改了 Key 时，旧 Key 迟到的响应一律丢弃——
  // 否则界面会拿新 Key 的输入框声称「已连接」，或把旧 Key 的结果挂在新 Key 名下
  const keyRef = useRef(apiKey)
  keyRef.current = apiKey

  useEffect(() => {
    if (cooldown <= 0) return
    const timer = window.setTimeout(() => setCooldown((s) => Math.max(0, s - 1)), 1000)
    return () => window.clearTimeout(timer)
  }, [cooldown])

  const connected = conn.state === 'ok'
  const byName = useMemo(
    () => new Map((connected ? conn.tools : []).map((t) => [t.name, t] as const)),
    [conn, connected],
  )
  const selected = isPlaygroundTool(toolName) ? byName.get(toolName) : undefined
  const fields = useMemo(() => schemaFields(selected?.inputSchema), [selected])
  const defaults = useMemo(() => defaultValues(fields), [fields])
  const values = valuesByTool[toolName] ?? defaults
  const missing = missingRequired(fields, values)
  const runnable =
    connected && !!selected && isToolReadOnly(selected) && missing.length === 0 && cooldown === 0 && !running

  // 下拉恒列白名单全部成员：连接后这把 Key 调不到的置灰，一眼看得出缺什么
  const toolOptions = useMemo(
    () =>
      PLAYGROUND_TOOLS.map((name) => {
        const live = byName.get(name)
        const catalog = catalogTools.find((t) => t.name === name)
        return {
          value: name,
          disabled: connected && !live,
          title: connected && !live ? '这把 Key 调不到：缺少权限点，或工具已被停用' : undefined,
          search: `${live?.title ?? catalog?.title ?? ''} ${displayToolName(name)}`,
          label: (
            <span className="inline-flex items-baseline gap-2">
              <span>{live?.title || catalog?.title || name}</span>
              <code className="font-mono text-xs text-ink-5">{displayToolName(name)}</code>
            </span>
          ),
        }
      }),
    [byName, catalogTools, connected],
  )

  const code = useMemo(() => {
    const raw = tab === 'response' ? runView?.response : runView?.request
    const text = JSON.stringify(raw, null, 2) ?? ''
    const lines = text.split('\n')
    if (lines.length <= MAX_LINES) return text
    return `${lines.slice(0, MAX_LINES).join('\n')}\n… 共 ${lines.length} 行，仅显示前 ${MAX_LINES} 行`
  }, [runView, tab])

  const onKeyChange = (next: string) => {
    onApiKeyChange(next)
    // Key 一改，之前 tools/list 的结果与执行结果就不再对应当前这把 Key
    if (conn.state !== 'idle') setConn({ state: 'idle' })
    setRunView(null)
  }

  // 「连接」= 用这把 Key 发一次 tools/list：拿到参数 schema，以及它实际能调的工具
  const connect = async () => {
    const key = apiKey.trim()
    if (!key) {
      toast({ title: '请先填入 API Key', variant: 'destructive' })
      keyInputRef?.current?.focus()
      return
    }
    setConn({ state: 'connecting' })
    try {
      const res = await mcpApi.rpc(key, { jsonrpc: '2.0', id: 0, method: 'tools/list' })
      if (keyRef.current.trim() !== key) return
      if (!isRpcResponse(res)) {
        setConn({ state: 'error', hint: transportHint(res) })
        return
      }
      const error = res.json?.error
      if (error) {
        setConn({ state: 'error', hint: { ...describeRpcError(error.code, error.message ?? ''), tone: 'error' } })
        return
      }
      const tools = parseToolList(res.json?.result)
      setConn({ state: 'ok', tools })
      // 当前选中的工具这把 Key 调不到时，换到第一个调得到的
      const callable = new Set(tools.map((t) => t.name))
      if (!callable.has(toolName)) {
        const first = PLAYGROUND_TOOLS.find((n) => callable.has(n))
        if (first) setToolName(first)
      }
    } catch (e) {
      if (keyRef.current.trim() !== key) return
      setConn({ state: 'error', hint: { ...describeNetworkError(e), tone: 'error' } })
    }
  }

  const setField = (name: string, value: FieldValues[string] | undefined) => {
    setValuesByTool((prev) => {
      const next: FieldValues = { ...(prev[toolName] ?? defaults) }
      if (value === undefined || (typeof value === 'string' && value.trim() === '')) delete next[name]
      else next[name] = value
      return { ...prev, [toolName]: next }
    })
  }

  const run = async () => {
    if (!runnable || !selected) return
    const built = buildArguments(fields, values)
    if (!built.ok) {
      toast({ title: built.error, variant: 'destructive' })
      return
    }
    const request = {
      jsonrpc: '2.0',
      id: nextId.current++,
      method: 'tools/call',
      params: { name: selected.name, arguments: built.args },
    }
    setRunning(true)
    const started = performance.now()
    try {
      const res = await mcpApi.rpc(apiKey, request)
      if (keyRef.current !== apiKey) return
      const outcome = interpretCallResponse(res)
      setRunView({
        tool: selected.name,
        request,
        response: outcome.response,
        hint: outcome.hint,
        meta: `HTTP ${res.status} · ${Math.round(performance.now() - started)} ms`,
      })
      if (outcome.cooldown > 0) setCooldown(outcome.cooldown)
    } catch (e) {
      if (keyRef.current !== apiKey) return
      const hint = describeNetworkError(e)
      setRunView({
        tool: selected.name,
        request,
        response: { error: hint.title, detail: hint.detail },
        hint: { ...hint, tone: 'error' },
        meta: '未收到响应',
      })
    } finally {
      setRunning(false)
    }
  }

  let toolNote: ReactNode
  if (!connected) {
    toolNote = '连接 API Key 后可选工具'
  } else if (!selected) {
    toolNote = (
      <span className="text-poison-text">
        这把 Key 调不到 {displayToolName(toolName)}：缺少权限点，或工具已被停用
      </span>
    )
  } else if (!isToolReadOnly(selected)) {
    toolNote = <span className="text-poison-text">注册表把 {displayToolName(toolName)} 标成了写工具，试跑台不执行</span>
  } else {
    toolNote = selected.description || '该工具没有说明'
  }

  const formVisible = connected && !!selected && isToolReadOnly(selected)
  const callableCount = PLAYGROUND_TOOLS.filter((n) => byName.has(n)).length

  return (
    <SectionCard title="只读试跑台" icon={FlaskConical} subtitle={`${PLAYGROUND_TOOLS.length} 个只读工具`}>
      <div className="space-y-4">
        {/* 凭据：恒掩码（§9.5），不提供显示明文的开关 */}
        <div className="space-y-2">
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-72 max-w-2xl flex-1 space-y-1">
              <label htmlFor="mcp-playground-key" className="text-xs text-ink-5">
                API Key
              </label>
              <Input.Password
                id="mcp-playground-key"
                ref={keyInputRef}
                visibilityToggle={false}
                autoComplete="new-password"
                value={apiKey}
                onChange={(e) => onKeyChange(e.target.value)}
                onPressEnter={connect}
                placeholder="zr_…（在「密钥」页签签发）"
              />
            </div>
            <Button onClick={connect} loading={conn.state === 'connecting'} disabled={!apiKey.trim()}>
              连接
            </Button>
          </div>
          <p className="text-xs text-ink-5">Key 只留在本页内存，刷新即清</p>

          {conn.state === 'ok' && (
            <p className="flex flex-wrap items-center gap-2 text-xs text-ink-4">
              <Tag tone="green">已连接</Tag>
              <span className="tabular-nums">
                {callableCount > 0
                  ? `这把 Key 可调 ${callableCount} / ${PLAYGROUND_TOOLS.length} 个只读工具`
                  : '这把 Key 调不到任何只读工具——检查它的权限点（assets:read / tasks:read / governance:read）'}
              </span>
            </p>
          )}
          {conn.state === 'error' && (
            <Alert
              type={conn.hint.tone}
              showIcon
              title={conn.hint.title}
              description={conn.hint.detail || undefined}
              action={
                <Button size="small" onClick={connect}>
                  重试
                </Button>
              }
            />
          )}
        </div>

        {/* 工具：下拉即白名单 */}
        <div className="space-y-1">
          <label htmlFor="mcp-playground-tool" className="text-xs text-ink-5">
            工具
          </label>
          <Select<string>
            id="mcp-playground-tool"
            className="w-full"
            showSearch
            disabled={!connected}
            value={toolName}
            onChange={(v) => setToolName(v)}
            options={toolOptions}
            filterOption={(input, option) =>
              String(option?.search ?? '')
                .toLowerCase()
                .includes(input.trim().toLowerCase())
            }
            loading={conn.state === 'connecting'}
          />
          <p className="text-xs leading-5 text-ink-4">{toolNote}</p>
        </div>

        {/* 参数：按 inputSchema 渲染 */}
        {formVisible && (
          fields.length > 0 ? (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3">
              {fields.map((f) => (
                <FieldControl
                  key={f.name}
                  field={f}
                  value={values[f.name]}
                  onChange={(v) => setField(f.name, v)}
                  onSubmit={run}
                />
              ))}
            </div>
          ) : (
            <p className="text-xs text-ink-5">该工具没有参数</p>
          )
        )}

        {/* 运行前提示 ＋ 执行：主按钮每个区域最多一个（§5.1）。Alert 用 title（antd 6 起 message 已弃用） */}
        <Alert
          type="warning"
          showIcon
          title="试跑台仅限只读工具，会产生真实数据查询"
          action={
            <Button
              type="primary"
              className="btn-inverse"
              loading={running}
              disabled={!runnable}
              onClick={run}
              icon={<Play className="h-3.5 w-3.5" />}
              title={missing.length > 0 ? `必填：${missing.join('、')}` : undefined}
            >
              {cooldown > 0 ? `${cooldown} 秒后可重试` : '执行'}
            </Button>
          }
        />

        {/* 结果：JSON 文本（CodeViewer 按文本节点渲染，§9.2），自带复制 */}
        {runView ? (
          <div className="space-y-2">
            {runView.hint && (
              <Alert
                type={runView.hint.tone}
                showIcon
                title={runView.hint.title}
                description={runView.hint.detail || undefined}
              />
            )}
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Segmented
                size="small"
                value={tab}
                onChange={(v) => setTab(v as ResultTab)}
                options={[
                  { label: '响应', value: 'response' },
                  { label: '请求', value: 'request' },
                ]}
              />
              <span className="font-mono text-xs tabular-nums text-ink-5">{runView.meta}</span>
            </div>
            <CodeViewer
              filename={tab === 'response' ? `${runView.tool}.json` : 'request.json'}
              language="json"
              code={code}
              maxHeight={480}
            />
          </div>
        ) : (
          <EmptyState
            className="max-w-none py-8"
            title="还没有执行结果"
            description="选好工具、填完必填参数后点「执行」，这里显示 JSON 响应"
          />
        )}
      </div>
    </SectionCard>
  )
}

interface FieldControlProps {
  field: SchemaField
  value: FieldValues[string] | undefined
  onChange: (v: FieldValues[string] | undefined) => void
  /** 文本框里按回车即执行 */
  onSubmit: () => void
}

function FieldControl({ field, value, onChange, onSubmit }: FieldControlProps) {
  const id = `mcp-playground-arg-${field.name}`
  let control: ReactNode
  switch (field.kind) {
    case 'enum':
      control = (
        <Select<string | number>
          id={id}
          className="w-full"
          allowClear={!field.required}
          placeholder="不传"
          value={typeof value === 'string' || typeof value === 'number' ? value : undefined}
          options={(field.options ?? []).map((o) => ({ value: o, label: o === '' ? '留空' : String(o) }))}
          onChange={(v) => onChange(v)}
        />
      )
      break
    case 'boolean':
      control = (
        <Select<string>
          id={id}
          className="w-full"
          allowClear
          placeholder="不传"
          value={typeof value === 'boolean' ? String(value) : undefined}
          options={[
            { value: 'true', label: 'true' },
            { value: 'false', label: 'false' },
          ]}
          onChange={(v) => onChange(v === undefined || v === null ? undefined : v === 'true')}
        />
      )
      break
    case 'integer':
    case 'number':
      control = (
        <InputNumber
          id={id}
          className="w-full"
          min={field.minimum}
          max={field.maximum}
          value={typeof value === 'number' ? value : undefined}
          onChange={(v) => onChange(typeof v === 'number' ? v : undefined)}
        />
      )
      break
    case 'json':
      control = (
        <Input.TextArea
          id={id}
          rows={2}
          className="font-mono text-xs"
          placeholder="JSON"
          value={typeof value === 'string' ? value : ''}
          onChange={(e) => onChange(e.target.value)}
        />
      )
      break
    default:
      control = (
        <Input
          id={id}
          value={typeof value === 'string' || typeof value === 'number' ? String(value) : ''}
          onChange={(e) => onChange(e.target.value)}
          onPressEnter={onSubmit}
        />
      )
  }
  return (
    <div className="space-y-1">
      <label htmlFor={id} className="text-xs text-ink-5">
        <code className="font-mono text-ink-4">{field.name}</code>
        {field.required && <span className="text-poison-text"> *</span>}
      </label>
      {control}
      {field.description && (
        <p className="line-clamp-2 text-xs leading-5 text-ink-5" title={field.description}>
          {field.description}
        </p>
      )}
    </div>
  )
}

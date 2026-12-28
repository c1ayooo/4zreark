import { useSearchParams } from 'react-router-dom'
import { SegmentedControl } from '@/components/intel'
import { ApiKeyManager } from '@/components/settings/ApiKeyManager'
import { MCPGovernancePanel } from '@/pages/settings/components/MCPGovernancePanel'
import AccessTab from './components/AccessTab'
import AuditTab from './components/AuditTab'

// MCP 中心（docs/UI-DESIGN.md §6.8）：外部 agent 访问本平台的唯一入口。
// 四页签（接入 / 调用审计 / 密钥 / 安全策略），?tab= 写入 URL，默认接入；
// 整页管理员可见（路由护栏见 App.tsx /mcp）。接入页签内含 SKILL 下载与只读试跑台
// （components/mcp/PlaygroundPanel.tsx，工具白名单硬编码、不含写工具）。

type McpTab = 'access' | 'audit' | 'keys' | 'policy'

const TAB_DEFAULT: McpTab = 'access'

function parseTab(raw: string | null): McpTab {
  if (raw === 'audit' || raw === 'keys' || raw === 'policy') return raw
  return TAB_DEFAULT
}

export default function McpCenterPage() {
  const [searchParams, setSearchParams] = useSearchParams()
  const tab = parseTab(searchParams.get('tab'))

  const setTab = (next: McpTab) => {
    const params = new URLSearchParams(searchParams)
    // 页签互斥：切走审计时带走其筛选参数，避免残留参数影响其它页签的深链语义
    if (next !== 'audit') {
      for (const k of ['tool', 'key', 'status', 'from', 'to', 'page']) params.delete(k)
    }
    if (next === TAB_DEFAULT) params.delete('tab')
    else params.set('tab', next)
    setSearchParams(params, { replace: true })
  }

  return (
    <div className="space-y-4">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-ink-1">MCP 中心</h1>
          <p className="mt-1 max-w-3xl text-xs leading-5 text-ink-5">
            外部 agent 访问本平台的唯一入口：工具目录、密钥、调用审计与限流策略
          </p>
        </div>
        <SegmentedControl<McpTab>
          ariaLabel="MCP 中心页签"
          value={tab}
          onChange={setTab}
          options={[
            { value: 'access', label: '接入' },
            { value: 'audit', label: '调用审计' },
            { value: 'keys', label: '密钥' },
            { value: 'policy', label: '安全策略' },
          ]}
        />
      </header>

      {tab === 'access' && <AccessTab />}
      {tab === 'audit' && <AuditTab />}
      {tab === 'keys' && <ApiKeyManager />}
      {tab === 'policy' && <MCPGovernancePanel />}
    </div>
  )
}

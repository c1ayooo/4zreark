import { Tabs } from 'antd'
import { useSearchParams } from 'react-router-dom'
import { Radio, KeyRound, GitCompare, Code2, Quote, Boxes, ScrollText, Globe, PackageSearch, Terminal, RefreshCw } from 'lucide-react'
import ToolUpdatePanel from '@/pages/tools/ToolUpdatePanel'
import OOBPanel from '@/pages/tools/panels/OOBPanel'
import CredsPanel from '@/pages/tools/panels/CredsPanel'
import DiffPanel from '@/pages/tools/panels/DiffPanel'
import WebReconPanel from '@/pages/tools/panels/WebReconPanel'
import QuotePanel from '@/pages/tools/panels/QuotePanel'
import ComponentPanel from '@/pages/tools/panels/ComponentPanel'
import PlaybookPanel from '@/pages/tools/panels/PlaybookPanel'
import TakeoverPanel from '@/pages/tools/panels/TakeoverPanel'
import ExtractPanel from '@/pages/tools/panels/ExtractPanel'
import RuntimePanel from '@/pages/tools/panels/RuntimePanel'

// 页内页签写入 ?tab=（合并页约定）：/takeover 旧地址重定向到 /tools?tab=takeover，
// 刷新与分享后停在原页签；无效值回落到第一个页签。
const TAB_KEYS = ['oob', 'creds', 'diff', 'web', 'quote', 'component', 'playbook', 'takeover', 'extract', 'updates', 'runtime'] as const
type TabKey = (typeof TAB_KEYS)[number]
const TAB_DEFAULT: TabKey = 'oob'

function parseTab(raw: string | null): TabKey {
  return (TAB_KEYS as readonly string[]).includes(raw ?? '') ? (raw as TabKey) : TAB_DEFAULT
}

export default function ToolkitPage() {
  const [searchParams, setSearchParams] = useSearchParams()
  const tab = parseTab(searchParams.get('tab'))

  const setTab = (next: string) => {
    setSearchParams(next === TAB_DEFAULT ? {} : { tab: next }, { replace: true })
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">工具箱</h1>
        <p className="mt-1 text-sm text-muted-foreground">
          手工验证工具。所有会发流量的操作都要求资产组授权（资产组种子），凭据验证只做只读探测。
        </p>
      </div>

      <Tabs
        activeKey={tab}
        onChange={setTab}
        items={[
          { key: 'oob', label: <span className="flex items-center gap-2"><Radio className="h-4 w-4" />带外验证</span>, children: <OOBPanel /> },
          { key: 'creds', label: <span className="flex items-center gap-2"><KeyRound className="h-4 w-4" />凭据验证</span>, children: <CredsPanel /> },
          { key: 'diff', label: <span className="flex items-center gap-2"><GitCompare className="h-4 w-4" />差分组</span>, children: <DiffPanel /> },
          { key: 'web', label: <span className="flex items-center gap-2"><Code2 className="h-4 w-4" />JS 侦察</span>, children: <WebReconPanel /> },
          { key: 'quote', label: <span className="flex items-center gap-2"><Quote className="h-4 w-4" />引文校验</span>, children: <QuotePanel /> },
          { key: 'component', label: <span className="flex items-center gap-2"><Boxes className="h-4 w-4" />组件 CVE</span>, children: <ComponentPanel /> },
          { key: 'playbook', label: <span className="flex items-center gap-2"><ScrollText className="h-4 w-4" />验证剧本</span>, children: <PlaybookPanel /> },
          { key: 'takeover', label: <span className="flex items-center gap-2"><Globe className="h-4 w-4" />接管检测</span>, children: <TakeoverPanel /> },
          { key: 'extract', label: <span className="flex items-center gap-2"><PackageSearch className="h-4 w-4" />报文提取</span>, children: <ExtractPanel /> },
          { key: 'updates', label: <span className="flex items-center gap-2"><RefreshCw className="h-4 w-4" />更新策略</span>, children: <ToolUpdatePanel /> },
          { key: 'runtime', label: <span className="flex items-center gap-2"><Terminal className="h-4 w-4" />运行时</span>, children: <RuntimePanel /> },
        ]}
      />
    </div>
  )
}

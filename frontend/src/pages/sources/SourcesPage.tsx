import { useSearchParams } from 'react-router-dom'

import { SegmentedControl } from '@/components/intel'
import { useAuthStore } from '@/store/auth'

import EnginesPanel from './components/EnginesPanel'
import EnterprisePanel from './components/EnterprisePanel'
import { SOURCES_TABS, SOURCES_TAB_DEFAULT, type SourcesTab } from './tabs'

// 数据源页 /sources（信息收集「配置」工作区「数据源」页唯一成员，页内两页签用 ?tab= 自管）：
//   资产搜索引擎（默认，原页面整体平移）：测绘 / 被动 / 导入源的 API Key 台账
//   企业信息数据源（admin 档）：企查查 / 爱企查 / 天眼查扫码登录与会话托管
//     ——✅ 2026-12-30 自系统设置「数据源会话」迁入；后端 /api/datasource-sessions/*
//     仍是 AdminMiddleware，operator 只见资产搜索引擎页签（tabs.ts 有口径说明）
export default function SourcesPage() {
  const role = useAuthStore((s) => s.user?.role ?? 'viewer')
  const [searchParams, setSearchParams] = useSearchParams()

  const tabs = SOURCES_TABS.filter((t) => !t.roles || t.roles.includes(role))
  // 非法值与当前角色看不到的页签都回退默认，不改写 URL
  const tab =
    tabs.find((t) => t.value === searchParams.get('tab'))?.value ?? SOURCES_TAB_DEFAULT

  const setTab = (next: SourcesTab) => {
    const params = new URLSearchParams(searchParams)
    if (next === SOURCES_TAB_DEFAULT) params.delete('tab')
    else params.set('tab', next)
    setSearchParams(params, { replace: true })
  }

  return (
    <div className="space-y-4">
      <header className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
        <h1 className="text-xl font-semibold leading-7 text-ink-1">数据源</h1>
        {/* 只剩一个可见页签（operator）时不出分段控件——一个选项的分段条只是噪音 */}
        {tabs.length > 1 && (
          <SegmentedControl<SourcesTab>
            ariaLabel="数据源页签"
            value={tab}
            onChange={setTab}
            options={tabs.map((t) => ({ value: t.value, label: t.label }))}
          />
        )}
      </header>

      {tab === 'engines' && <EnginesPanel />}
      {tab === 'enterprise' && <EnterprisePanel />}
    </div>
  )
}

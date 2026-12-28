import { useSearchParams } from 'react-router-dom'

import { SegmentedControl } from '@/components/intel'
import { useAuthStore } from '@/store/auth'

import TargetsPanel from './components/TargetsPanel'
import EnterprisePanel from './components/EnterprisePanel'
import DigitalAssetsPage from './components/DigitalAssetsPage'
import LocalDocumentsPage from './components/LocalDocumentsPage'
import IcpPanel from './components/IcpPanel'
import { COLLECTION_TABS, COLLECTION_TAB_DEFAULT, type CollectionTab } from './tabs'

// 采集目标页 /collection（UI-DESIGN §6.24）：信息收集「采集」工作区的唯一成员，所以页头
// 没有工作区页签条，五个页内页签由本页自管（分段控件 §5.2，写 ?tab=）。
//   采集目标（默认）：种子 / 企业候选 / 发现候选合并表
//   企业 / 数字资产 / 本地文档 / 备案查询：原 /enterprise 的四个页签整体平移（§6.16）
// 路由是 ROLE_ALL（承接原 /seeds 的档位）；后四页签按角色在页内过滤，user/viewer 只剩合并表。
// 切页签保留 ?project_id= 等其余参数；旧地址 /seeds /enterprise /digital-assets /local-documents
// 由 App.tsx 的 QueryRedirect 带着原 query 跳到这里。
export default function CollectionPage() {
  const role = useAuthStore((s) => s.user?.role ?? 'viewer')
  const [searchParams, setSearchParams] = useSearchParams()

  const tabs = COLLECTION_TABS.filter((t) => !t.roles || t.roles.includes(role))
  // 非法值与当前角色看不到的页签都回退默认，不改写 URL
  const tab =
    tabs.find((t) => t.value === searchParams.get('tab'))?.value ?? COLLECTION_TAB_DEFAULT

  const setTab = (next: CollectionTab) => {
    const params = new URLSearchParams(searchParams)
    if (next === COLLECTION_TAB_DEFAULT) params.delete('tab')
    else params.set('tab', next)
    setSearchParams(params, { replace: true })
  }

  return (
    <div className="space-y-4">
      <header className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
        <h1 className="text-xl font-semibold leading-7 text-ink-1">采集目标</h1>
        {/* 只剩一个可见页签（user/viewer）时不出分段控件——一个选项的分段条只是噪音 */}
        {tabs.length > 1 && (
          <SegmentedControl<CollectionTab>
            ariaLabel="采集目标页签"
            value={tab}
            onChange={setTab}
            options={tabs.map((t) => ({ value: t.value, label: t.label }))}
          />
        )}
      </header>

      {tab === 'targets' && <TargetsPanel />}
      {tab === 'enterprise' && <EnterprisePanel />}
      {tab === 'digital' && <DigitalAssetsPage />}
      {tab === 'docs' && <LocalDocumentsPage />}
      {tab === 'icp' && <IcpPanel />}
    </div>
  )
}

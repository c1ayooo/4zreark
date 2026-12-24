import { useQuery } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import { watchApi } from '@/api/watch'
import { subApi } from '@/api/sub'
import { SegmentedControl } from '@/components/intel'
import WatchListTab from './components/WatchListTab'
import RulesTab from './components/RulesTab'
import ChannelsTab from './components/ChannelsTab'

// 通知推送与关注产品监控（docs/UI-DESIGN.md §6.4，原型 P07/P08）：
// 右上三段 Tab（关注产品清单 / 组件订阅规则 / 推送渠道），?tab= 写入 URL，
// 刷新与分享后停在原 Tab（§4）。三个 Tab 的计数实时来自各自接口。

type WatchTab = 'list' | 'rules' | 'channels'

const TAB_DEFAULT: WatchTab = 'list'

function parseTab(raw: string | null): WatchTab {
  return raw === 'rules' || raw === 'channels' ? raw : TAB_DEFAULT
}

export default function WatchPage() {
  const [searchParams, setSearchParams] = useSearchParams()
  const tab = parseTab(searchParams.get('tab'))

  // 计数：三段查询常驻（清单总览 / 规则数 / 渠道数），切 Tab 只换内容不重复请求
  const overview = useQuery({ queryKey: ['watch', 'overview'], queryFn: watchApi.overview })
  const rules = useQuery({ queryKey: ['sub', 'rules'], queryFn: subApi.listRules })
  const channels = useQuery({ queryKey: ['watch', 'channels'], queryFn: () => watchApi.listChannels('both') })

  const setTab = (next: WatchTab) => {
    setSearchParams(next === TAB_DEFAULT ? {} : { tab: next }, { replace: true })
  }

  return (
    <div className="space-y-4">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-ink-1">通知推送与关注产品监控</h1>
          <p className="mt-1 max-w-3xl text-xs leading-5 text-ink-5">
            当前账号独立维护关注产品清单，并通过订阅规则向飞书、钉钉、企业微信、Telegram
            或自定义 Webhook 推送告警。
          </p>
        </div>
        <SegmentedControl<WatchTab>
          ariaLabel="监控分段"
          value={tab}
          onChange={setTab}
          options={[
            { value: 'list', label: '关注产品清单', count: overview.data?.data?.stats.group_total },
            { value: 'rules', label: '组件订阅规则', count: rules.data?.data.rules.length },
            { value: 'channels', label: '推送渠道', count: channels.data?.data.configs.length },
          ]}
        />
      </header>

      {tab === 'list' && <WatchListTab />}
      {tab === 'rules' && <RulesTab />}
      {tab === 'channels' && <ChannelsTab />}
    </div>
  )
}

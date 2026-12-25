import { useQuery } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import { watchApi } from '@/api/watch'
import { subApi } from '@/api/sub'
import { notifyApi } from '@/api/notify'
import { SegmentedControl } from '@/components/intel'
import WatchListTab from './components/WatchListTab'
import RulesTab from './components/RulesTab'
import ChannelsTab from './components/ChannelsTab'
import InboxTab from './components/InboxTab'
import HitsTab from './components/HitsTab'

// 通知与关注产品监控（docs/UI-DESIGN.md §6.4，原型 P07/P08；基座 /notify 页面已并入本页）：
// 五段 Tab（通知中心 / 关注清单 / 订阅规则 / 推送渠道 / 命中记录），?tab= 写入 URL，
// 刷新与分享后停在原 Tab（§4）。默认通知中心；旧值 list/rules/channels 全兼容，
// 旧 /notify 深链的 ?tab=inbox 也归一到通知中心。各 Tab 计数实时来自各自接口。

type WatchTab = 'center' | 'list' | 'rules' | 'channels' | 'hits'

const TAB_DEFAULT: WatchTab = 'center'

function parseTab(raw: string | null): WatchTab {
  if (raw === 'list' || raw === 'rules' || raw === 'channels' || raw === 'hits') return raw
  // center / inbox（旧 /notify 深链）/ 空值 / 其他 → 默认通知中心
  return TAB_DEFAULT
}

export default function WatchPage() {
  const [searchParams, setSearchParams] = useSearchParams()
  const tab = parseTab(searchParams.get('tab'))

  // 计数：四段查询常驻，切 Tab 只换内容不重复请求；未读数与页头铃铛共用同一缓存键
  const overview = useQuery({ queryKey: ['watch', 'overview'], queryFn: watchApi.overview })
  const rules = useQuery({ queryKey: ['sub', 'rules'], queryFn: subApi.listRules })
  const channels = useQuery({ queryKey: ['watch', 'channels'], queryFn: () => watchApi.listChannels('both') })
  const unread = useQuery({
    queryKey: ['notify', 'unread'],
    queryFn: notifyApi.unreadCount,
    refetchInterval: 30_000,
    staleTime: 10_000,
  })

  const setTab = (next: WatchTab) => {
    setSearchParams(next === TAB_DEFAULT ? {} : { tab: next }, { replace: true })
  }

  return (
    <div className="space-y-4">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-ink-1">通知推送与关注产品监控</h1>
          <p className="mt-1 max-w-3xl text-xs leading-5 text-ink-5">
            站内通知中心与个人关注产品清单：命中后经订阅规则向飞书、钉钉、企业微信、Telegram
            或自定义 Webhook 推送告警。
          </p>
        </div>
        <SegmentedControl<WatchTab>
          ariaLabel="监控分段"
          value={tab}
          onChange={setTab}
          options={[
            { value: 'center', label: '通知中心', count: unread.data?.data?.count || undefined },
            { value: 'list', label: '关注清单', count: overview.data?.data?.stats.group_total },
            { value: 'rules', label: '订阅规则', count: rules.data?.data.rules.length },
            { value: 'channels', label: '推送渠道', count: channels.data?.data.configs.length },
            { value: 'hits', label: '命中记录' },
          ]}
        />
      </header>

      {tab === 'center' && <InboxTab />}
      {tab === 'list' && <WatchListTab />}
      {tab === 'rules' && <RulesTab />}
      {tab === 'channels' && <ChannelsTab />}
      {tab === 'hits' && <HitsTab />}
    </div>
  )
}

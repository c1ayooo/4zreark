import { useEffect, useMemo, useState } from 'react'
import { Button, Input, Select } from 'antd'
import { Filter, Plus } from 'lucide-react'
import { Tag } from '@/components/intel'
import { SectionCard } from '@/components/intel'
import type { WatchChannelRow } from '@/api/watch'
import type { SubRule, SubRuleInput, SubMatchSource, SubMinMaturity, SubMinSeverity } from '@/api/sub'
import { cn } from '@/lib/utils'

// 订阅规则表单（docs/UI-DESIGN.md §5.16，原型 P08）：字段行高 40px、标签 12 ink.5、
// 必填带 *。首行四列（名称 24% ｜ 匹配来源 36% ｜ 成熟度 16% ｜ 严重度 16%）＋ 主按钮；
// 第二行通栏＝额外补充关键词；第三行＝目标渠道芯片多选 ＋ 帮助文字。
// 用于新增（initial 为空，提交走 create）与编辑（initial 为既有规则，提交走 update）。

const MATURITY_OPTIONS: { value: SubMinMaturity; label: string }[] = [
  { value: 'T2', label: 'T2 已归档有效 PoC' },
  { value: 'T3', label: 'T3 及以上权威校验' },
  { value: 'T4', label: '仅 T4 实战验真（最高置信度）' },
  { value: 'any', label: '不限（含 T0 公告）' },
]

const SEVERITY_OPTIONS: { value: SubMinSeverity; label: string }[] = [
  { value: 'high', label: '高危及以上 (High+)' },
  { value: 'critical', label: '严重及以上 (Critical+)' },
  { value: 'medium', label: '中危及以上 (Medium+)' },
  { value: 'any', label: '不限' },
]

const SOURCE_OPTIONS: { value: SubMatchSource; label: string }[] = [
  { value: 'watch', label: '关联当前生效的关注产品（推荐）' },
  { value: 'keywords', label: '仅按下方关键词匹配' },
]

/** 逗号/中文逗号分隔的关键词解析（P08 占位文案同款输入） */
export function parseKeywords(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(/[,，;；\s]+/)
        .map((s) => s.trim())
        .filter(Boolean)
    )
  )
}

interface RuleFormProps {
  /** 「生效清单：<模式>（N 组）」琥珀胶囊文案 */
  effectiveLabel: string
  quota?: { delivered: number; quota: number }
  /** 本用户可见渠道（用于目标渠道芯片；只展示启用的） */
  channels?: WatchChannelRow[]
  submitting?: boolean
  editing?: SubRule | null
  onSubmit: (input: SubRuleInput) => void
  onCancelEdit?: () => void
}

const labelCls = 'text-xs text-ink-5'

export default function RuleForm({
  effectiveLabel,
  quota,
  channels,
  submitting,
  editing,
  onSubmit,
  onCancelEdit,
}: RuleFormProps) {
  const [name, setName] = useState('')
  const [matchSource, setMatchSource] = useState<SubMatchSource>('watch')
  const [minMaturity, setMinMaturity] = useState<SubMinMaturity>('T2')
  const [minSeverity, setMinSeverity] = useState<SubMinSeverity>('high')
  const [keywordsRaw, setKeywordsRaw] = useState('')
  // 空数组＝全部启用渠道（后端契约 §A.11）；选了具体渠道则为渠道名列表
  const [pickedChannels, setPickedChannels] = useState<string[]>([])

  // 编辑态切换时同步表单值
  useEffect(() => {
    if (editing) {
      setName(editing.name)
      setMatchSource((editing.match_source as SubMatchSource) || 'watch')
      setMinMaturity(editing.min_maturity || 'T2')
      setMinSeverity(editing.min_severity || 'high')
      setKeywordsRaw((editing.keywords ?? []).join(', '))
      const chans = editing.channels ?? []
      setPickedChannels(chans.includes('all') ? [] : chans)
    } else {
      setName('')
      setMatchSource('watch')
      setMinMaturity('T2')
      setMinSeverity('high')
      setKeywordsRaw('')
      setPickedChannels([])
    }
  }, [editing])

  // 可选目标渠道＝本用户可见且启用的渠道（系统级 + 个人，契约 §C.9 listAllowedChannelNames）
  const enabledChannels = useMemo(() => (channels ?? []).filter((c) => c.enabled), [channels])
  const allChannels = pickedChannels.length === 0

  const toggleChannel = (name_: string) => {
    setPickedChannels((prev) =>
      prev.includes(name_) ? prev.filter((c) => c !== name_) : [...prev, name_]
    )
  }

  const submit = () => {
    if (!name.trim()) return
    onSubmit({
      name: name.trim(),
      match_source: matchSource,
      min_maturity: minMaturity,
      min_severity: minSeverity,
      keywords: parseKeywords(keywordsRaw),
      // 全部启用渠道 → []（后端语义：空列表＝全部启用渠道）
      channels: allChannels ? [] : pickedChannels,
      enabled: editing ? editing.enabled : true,
    })
    if (!editing) {
      // 新增成功路径由父组件 toast + 重新拉取；这里清空表单便于连续录入
      setName('')
      setKeywordsRaw('')
    }
  }

  return (
    <SectionCard
      icon={Filter}
      title={editing ? '编辑推送订阅规则' : '新增推送订阅规则'}
      subtitle="（联动当前账号关注产品）"
      extra={
        <div className="flex items-center gap-2">
          <Tag tone="core">
            <Filter className="h-3 w-3" aria-hidden />
            生效清单：{effectiveLabel}
          </Tag>
          <span className="text-xs text-ink-5 tabular-nums">
            额度 {quota ? quota.delivered : 0} / {quota ? quota.quota : 20}
          </span>
        </div>
      }
    >
      <div className="space-y-4">
        {/* 首行四列 ＋ 主按钮（§5.16） */}
        <div className="grid grid-cols-1 gap-3 md:grid-cols-[minmax(0,1.5fr)_minmax(0,2.2fr)_minmax(0,1fr)_minmax(0,1fr)_auto]">
          <div className="space-y-1">
            <label className={labelCls}>规则名称 *</label>
            <Input
              placeholder="例如：核心资产高危实锤秒推"
              value={name}
              maxLength={80}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <label className={labelCls}>产品匹配来源</label>
            <Select
              className="w-full"
              value={matchSource}
              onChange={(v) => setMatchSource(v)}
              options={SOURCE_OPTIONS}
            />
          </div>
          <div className="space-y-1">
            <label className={labelCls}>最低成熟度</label>
            <Select
              className="w-full"
              value={minMaturity}
              onChange={(v) => setMinMaturity(v)}
              options={MATURITY_OPTIONS}
            />
          </div>
          <div className="space-y-1">
            <label className={labelCls}>最低严重度</label>
            <Select
              className="w-full"
              value={minSeverity}
              onChange={(v) => setMinSeverity(v)}
              options={SEVERITY_OPTIONS}
            />
          </div>
          <div className="flex items-end gap-2">
            {editing && onCancelEdit && (
              <Button onClick={onCancelEdit} className="h-10 px-4">
                取消编辑
              </Button>
            )}
            <Button
              type="primary"
              className="btn-inverse h-10 px-4"
              icon={<Plus className="h-4 w-4" />}
              loading={submitting}
              disabled={!name.trim()}
              onClick={submit}
            >
              {editing ? '保存' : '添加'}
            </Button>
          </div>
        </div>

        {/* 第二行通栏：额外补充关键词 */}
        <div className="space-y-1">
          <label className={labelCls}>额外补充关键词（可选，与上方联动产品取并集）</label>
          <Input
            placeholder="nginx, spring, nacos, fortinet, pan-os, 用友"
            value={keywordsRaw}
            onChange={(e) => setKeywordsRaw(e.target.value)}
          />
        </div>

        {/* 第三行：目标渠道芯片多选 ＋ 帮助文字 */}
        <div className="space-y-1.5">
          <label className={labelCls}>目标渠道</label>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              aria-pressed={allChannels}
              onClick={() => setPickedChannels([])}
              className={cn(
                'inline-flex h-7 items-center gap-1 rounded-chip border px-2.5 text-xs transition-colors',
                allChannels
                  ? 'border-inverse bg-inverse text-inverse-fg'
                  : 'border-line bg-s1 text-ink-3 hover:bg-s2'
              )}
            >
              全部启用渠道
            </button>
            {enabledChannels.map((c) => {
              const active = pickedChannels.includes(c.name)
              return (
                <button
                  key={`${c.name}-${c.type}`}
                  type="button"
                  aria-pressed={active}
                  onClick={() => toggleChannel(c.name)}
                  className={cn(
                    'inline-flex h-7 items-center gap-1.5 rounded-chip border px-2.5 text-xs transition-colors',
                    active
                      ? 'border-inverse bg-inverse text-inverse-fg'
                      : 'border-line bg-s1 text-ink-3 hover:bg-s2'
                  )}
                >
                  <span
                    className={cn('h-1.5 w-1.5 rounded-full', c.enabled ? 'bg-ok' : 'bg-ink-6')}
                    aria-hidden
                  />
                  {c.name}
                </button>
              )
            })}
          </div>
          <p className="text-xs text-ink-5">
            {enabledChannels.length === 0
              ? '当前没有已保存且启用的渠道。启用并保存渠道后，规则即可向其投递。'
              : '可指定投递渠道；不选具体渠道＝投递到全部启用渠道。'}
          </p>
        </div>
      </div>
    </SectionCard>
  )
}

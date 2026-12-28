import type { JudgmentSkillUsed } from '@/api/sentinel'
import Tag from '@/components/intel/Tag'
import IdChip from '@/components/intel/IdChip'
import { asStringList } from '@/components/settings/skillSignals'

/**
 * 「本次判定使用的技能」：提交详情抽屉与提交详情页的判定卡共用（UI-DESIGN §6.23）。
 *
 * 数据是判定记录落库的 skills_used——读的是当时注入的技能与命中的信号，不随技能库后续改动漂移。
 * 技能按需调用、没有默认技能：没有技能过线也没人点名时为空，这次判定就是通用判定。
 */
export default function JudgmentSkills({ skills }: { skills: JudgmentSkillUsed[] | null | undefined }) {
  const items = Array.isArray(skills) ? skills.filter((s) => s && typeof s === 'object') : []

  return (
    <div>
      <div className="mb-1.5 text-[11px] font-medium text-muted-foreground">本次判定使用的技能</div>
      {items.length === 0 ? (
        <div className="text-[11px] text-muted-foreground">未匹配到技能，按通用判定</div>
      ) : (
        <div className="space-y-2">
          {items.map((s, i) => {
            const matched = asStringList(s.matched)
            return (
              <div key={`${s.id}-${i}`}>
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-[12px] font-medium text-foreground">{s.name || s.id}</span>
                  {s.version && (
                    <span className="font-mono text-[10px] text-muted-foreground">{s.version}</span>
                  )}
                  {/* 不只靠颜色表达：选中方式带文字 */}
                  <Tag tone={s.source === 'signal' ? 'blue' : 'neutral'}>
                    {sourceLabel(s.source)}
                  </Tag>
                </div>
                {matched.length > 0 && (
                  <div className="mt-1 flex flex-wrap gap-1">
                    {matched.map((m, j) => (
                      <IdChip key={`${m}-${j}`} value={m} />
                    ))}
                  </div>
                )}
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}

/** 选中方式：signal＝信号过线自动入选；explicit＝点名。未知取值原样显示，不猜 */
function sourceLabel(source: unknown): string {
  if (source === 'signal') return '信号匹配'
  if (source === 'explicit') return '手动指定'
  return typeof source === 'string' && source ? source : '—'
}

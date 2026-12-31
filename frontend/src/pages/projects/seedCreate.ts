import { projectApi, type PlanTriggerMode, type Seed, type SeedKind } from '@/api/projects'
import { seedCollectionApi } from '@/api/seedCollection'

export interface SeedCreateInput {
  kind: SeedKind
  value: string
  /** 0 表示“仅本次采集”，不创建监控计划 */
  intervalHours: number
  capability: Record<string, unknown>
  triggerMode: PlanTriggerMode
  changeCooldownMinutes: number
}

export interface SeedCreateOutcome {
  seed: Seed
  planRequested: boolean
  planEnabled: boolean
  planError: string
  collectRequested: boolean
  collectEnqueued: number
  collectError: string
  collectSkipped: boolean
}

const COLLECT_ONCE_KINDS: SeedKind[] = ['domain', 'company', 'cert']

/**
 * 添加种子的唯一前端编排：创建种子 → 按模式创建监控计划 / 立即入队一轮收集。
 * 种子与后续动作分开记账：种子已落库时，计划或入队的失败只作为部分成功返回，避免重试时撞唯一键。
 */
export async function createSeedEntry(
  projectId: number,
  input: SeedCreateInput
): Promise<SeedCreateOutcome> {
  const seedRes = await projectApi.createSeed({
    project_id: projectId,
    kind: input.kind,
    value: input.value,
    capability: input.capability,
  })
  const seed = seedRes.data
  const outcome: SeedCreateOutcome = {
    seed,
    planRequested: input.intervalHours > 0,
    planEnabled: false,
    planError: '',
    collectRequested: false,
    collectEnqueued: 0,
    collectError: '',
    collectSkipped: false,
  }

  if (input.intervalHours > 0) {
    try {
      await projectApi.createPlan({
        seed_id: seed.id,
        interval_hours: input.intervalHours,
        trigger_mode: input.triggerMode,
        change_cooldown_minutes: input.changeCooldownMinutes,
      })
      outcome.planEnabled = true
    } catch (e) {
      outcome.planError = (e as { message?: string })?.message || '未知原因'
    }
    return outcome
  }

  if (!COLLECT_ONCE_KINDS.includes(input.kind)) {
    // 这些类型后端不会入队；保留种子供后续在监控计划里使用，这不算失败。
    outcome.collectSkipped = true
    return outcome
  }
  outcome.collectRequested = true
  try {
    const res = await seedCollectionApi.collect(projectId, [seed.id])
    outcome.collectEnqueued = res.data?.enqueued ?? 0
    if (outcome.collectEnqueued === 0) {
      outcome.collectError = res.data?.skipped?.length
        ? `后端跳过了该种子：${res.data.skipped.join('、')}`
        : '未进入收集队列'
    }
  } catch (e) {
    outcome.collectError = (e as { message?: string })?.message || '请求失败'
  }
  return outcome
}

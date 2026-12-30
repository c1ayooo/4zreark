import { useEffect, useMemo, useState, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button, Input, Modal, Select, Switch } from 'antd'
import { intelModuleApi, type IntelModuleSwitch } from '@/api/intel'
import { publishApi, type PublishConfig } from '@/api/publish'
import Tag from '@/components/intel/Tag'
import { useConfirm } from '@/components/common/confirm-provider'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'

// 情报模块设置弹窗（UI-DESIGN §6.5）：由 /intel 标题行的齿轮按钮打开，仅管理员。
// 开关的名称、顺序、默认值都取自接口（module_switches），这里只有分组与说明文案。
// 属于硬规则 4 的危险能力（audit=true）打开前二次确认；后端逐条写操作日志。

interface Props {
  open: boolean
  onClose: () => void
}

// 说明文案按短名索引：写清「打开后会发生什么」，不重复标签。
const DESC: Record<string, string> = {
  kernel_sync: '定时从 CISA KEV / NVD / GHSA 拉取公告并归并成统一实体。关掉只是不再自动同步，已有数据照常可查。',
  kernel_fastlane: '单独按公开日期拉「刚披露的」CVSS≥9 或 KEV 漏洞，几十分钟进库，不必等主同步回填到近期。',
  kernel_poc: '高危待捕：每 5 分钟为一批严重/高危且成熟度低于 T2 的漏洞检索 GitHub PoC 仓库，同一漏洞 7 天内不重复。关着时不会出现 T1「线索」与 T2「归档」。',
  kernel_epss: '同步 FIRST EPSS 每日利用概率评分，参与紧迫度计算。',
  merge: '把各来源的记录归并成统一情报实体。关掉后列表不再出现新实体。',
  analysis: '对情报调用大模型生成五段式研判报告，按下面的触发范围计模型用量。',
  analysis_scope: '自动研判的范围：仅手动＝只在详情页点「研判」时；新增高危＝新收录的严重/高危；仅严重＝只研判严重级别。',
  audit_l2: '归档后的 PoC / 模板再交大模型做一遍代码审计（静态的 L1 审计始终会跑）。计模型用量。',
  archive_auto: '发现新的 GitHub 仓库载体时自动下载归档，会出网抓取仓库内容。关着时只能在详情页手动归档。',
  exposure: '定时为有指纹命中的情报生成 FOFA / 鹰图排查语句，本地做语法校验，不走模型。',
  publish: '把通过审计的已验证载体推送到模板仓，属于对外推送，目标仓与分支见配置。',
}

const GROUPS: Array<{ title: string; names: string[] }> = [
  { title: '采集', names: ['kernel_sync', 'kernel_fastlane', 'kernel_poc', 'kernel_epss', 'merge'] },
  { title: '分析', names: ['analysis', 'analysis_scope', 'audit_l2'] },
  { title: '出网与对外', names: ['archive_auto', 'exposure', 'publish'] },
]

const SCOPE_LABEL: Record<string, string> = {
  manual: '仅手动',
  new_high: '新增高危',
  critical_only: '仅严重',
}

export default function IntelSettingsModal({ open, onClose }: Props) {
  const confirm = useConfirm()
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const [draft, setDraft] = useState<Record<string, string>>({})

  // 发布区（2026-12-25）：独立发布令牌（与监控令牌池分离）＋ 发布仓址。
  // 令牌保存后只回掩码，永不回显。
  const [pubDraft, setPubDraft] = useState<{ repo: string; ref: string; token: string }>({
    repo: '',
    ref: '',
    token: '',
  })
  const pubQuery = useQuery({
    queryKey: ['publish-config'],
    queryFn: () => publishApi.config(),
    enabled: open,
  })
  const pub: PublishConfig | undefined = pubQuery.data?.data
  useEffect(() => {
    if (!pub) return
    setPubDraft({ repo: pub.repo, ref: pub.ref, token: '' })
  }, [pub])

  // 自动读取 GitHub 登录名：repo 为空或仍为默认值时，用 gh login 带出 owner
  const ghUserQuery = useQuery({
    queryKey: ['publish-gh-user'],
    queryFn: () => publishApi.ghUser(),
    enabled: open,
    retry: false,
  })
  const ghLogin = ghUserQuery.data?.data?.login ?? ''
  useEffect(() => {
    if (!ghLogin || !open) return
    setPubDraft((prev) => {
      if (prev.repo) return prev // 用户已手动填写
      return { ...prev, repo: `${ghLogin}/4zrecon-template` }
    })
  }, [ghLogin, open])

  const pubDirty = !!pub && (pubDraft.repo !== pub.repo || pubDraft.ref !== pub.ref || pubDraft.token !== '')

  const savePub = useMutation({
    mutationFn: () =>
      publishApi.save({
        repo: pubDraft.repo.trim() === pub?.repo ? undefined : pubDraft.repo.trim(),
        ref: pubDraft.ref.trim() === pub?.ref ? undefined : pubDraft.ref.trim(),
        token: pubDraft.token.trim() || undefined,
      }),
    onSuccess: () => {
      toast({ title: '发布配置已保存' })
      setPubDraft((p) => ({ ...p, token: '' }))
      queryClient.invalidateQueries({ queryKey: ['publish-config'] })
    },
    onError: (err) => {
      toast({ title: getErrorMessage(err, '发布配置保存失败'), variant: 'destructive' })
    },
  })

  const clearPubToken = useMutation({
    mutationFn: () => publishApi.save({ clear_token: true }),
    onSuccess: () => {
      toast({ title: '发布令牌已清除，回退环境变量/内置回退' })
      setPubDraft((p) => ({ ...p, token: '' }))
      queryClient.invalidateQueries({ queryKey: ['publish-config'] })
    },
    onError: (err) => {
      toast({ title: getErrorMessage(err, '清除失败'), variant: 'destructive' })
    },
  })

  const verifyPubToken = useMutation({
    mutationFn: () => publishApi.verify(),
    onSuccess: (res) => toast({ title: res.message }),
    onError: (err) => toast({ title: getErrorMessage(err, '验证失败'), variant: 'destructive' }),
  })

  const query = useQuery({
    queryKey: ['intel-module-settings'],
    queryFn: () => intelModuleApi.switches(),
    enabled: open,
  })
  const switches = useMemo(() => query.data ?? [], [query.data])

  // 服务端值回来或刷新后，草稿回到服务端值（未保存的改动丢弃）。
  useEffect(() => {
    if (!query.data) return
    setDraft(Object.fromEntries(query.data.map((sw) => [sw.name, sw.value])))
  }, [query.data])

  const dirty = switches.some((sw) => draft[sw.name] !== undefined && draft[sw.name] !== sw.value)

  const resetDraft = () => setDraft(Object.fromEntries(switches.map((sw) => [sw.name, sw.value])))

  const save = useMutation({
    mutationFn: async () => {
      // 只提交改动的项；枚举给字符串，布尔给 boolean。
      const patch: Record<string, boolean | string> = {}
      const turningOn: IntelModuleSwitch[] = []
      for (const sw of switches) {
        const next = draft[sw.name]
        if (next === undefined || next === sw.value) continue
        if (sw.choices?.length) {
          patch[sw.name] = next
          continue
        }
        const on = next === 'true'
        patch[sw.name] = on
        if (on && sw.audit) turningOn.push(sw)
      }
      // 危险能力逐个确认：任何一个取消，整次保存放弃。
      for (const sw of turningOn) {
        const ok = await confirm({
          title: `开启「${sw.label}」？`,
          description: `${DESC[sw.name] ?? ''} 开启与之后的关闭都会写入操作日志。`,
          confirmText: '开启',
        })
        if (!ok) return null
      }
      return intelModuleApi.save(patch)
    },
    onSuccess: (data) => {
      queryClient.setQueryData(['intel-module-settings'], data)
      toast({ title: '情报模块设置已保存' })
      onClose()
    },
    onError: (err) => {
      toast({ title: getErrorMessage(err, '保存失败'), variant: 'destructive' })
    },
  })

  const renderRow = (sw: IntelModuleSwitch) => {
    const value = draft[sw.name] ?? sw.value
    return (
      <div key={sw.name} className="flex items-start justify-between gap-6 py-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[13px] font-medium text-ink-1">{sw.label}</span>
            {sw.audit && <Tag tone="core">需审计</Tag>}
          </div>
          {DESC[sw.name] && <p className="mt-1 text-xs leading-5 text-ink-5">{DESC[sw.name]}</p>}
        </div>
        <div className="shrink-0">
          {sw.choices?.length ? (
            <Select
              size="small"
              style={{ width: 112 }}
              value={value}
              options={sw.choices.map((c) => ({ value: c, label: SCOPE_LABEL[c] ?? c }))}
              onChange={(v) => setDraft((p) => ({ ...p, [sw.name]: v }))}
              aria-label={sw.label}
            />
          ) : (
            <Switch
              size="small"
              checked={value === 'true'}
              onChange={(v) => setDraft((p) => ({ ...p, [sw.name]: v ? 'true' : 'false' }))}
              aria-label={sw.label}
            />
          )}
        </div>
      </div>
    )
  }

  const renderGroup = (title: string, names: string[]) => {
    const rows = names.map((n) => switches.find((sw) => sw.name === n)).filter((s): s is IntelModuleSwitch => !!s)
    if (rows.length === 0) return null
    return (
      <section key={title}>
        <h3 className="mt-1 border-b border-line pb-2 text-xs font-medium text-ink-4">{title}</h3>
        <div className="divide-y divide-line/60">{rows.map(renderRow)}</div>
      </section>
    )
  }

  // 发布区（独立保存，不随开关的「保存」提交）：发布令牌 + 发布仓址。
  const SOURCE_LABEL: Record<string, string> = {
    settings: '库内配置',
    env: '环境变量',
    fallback: '回退监控令牌',
  }
  const renderPublishSection = (): ReactNode => {
    if (!pub) return null
    return (
      <section>
        <h3 className="mt-1 border-b border-line pb-2 text-xs font-medium text-ink-4">发布</h3>
        <p className="mt-2 text-xs leading-5 text-ink-5">
          发布令牌独立于 GitHub 监控令牌池（发布需要 repo 写权限）。指纹候选发布与 PoC
          载体发布共用此令牌、仓址与「载体发布到模板仓」开关。
        </p>
        <div className="space-y-2.5 py-3">
          <div className="flex items-center justify-between gap-4">
            <span className="shrink-0 text-[13px] font-medium text-ink-1">发布令牌</span>
            <div className="flex min-w-0 items-center gap-2">
              {pub.token_set ? (
                <>
                  <span className="font-mono text-xs text-ink-4">{pub.token_masked}</span>
                  <Tag tone="core">{SOURCE_LABEL[pub.token_source] ?? pub.token_source}</Tag>
                </>
              ) : (
                <span className="text-xs text-ink-5">未配置（回退监控令牌）</span>
              )}
              <Button size="small" onClick={() => verifyPubToken.mutate()} disabled={verifyPubToken.isPending || !pub.token_set}>
                {verifyPubToken.isPending ? '验证中…' : '验证'}
              </Button>
              {pub.token_source === 'settings' && (
                <Button size="small" danger onClick={() => clearPubToken.mutate()} disabled={clearPubToken.isPending}>
                  清除
                </Button>
              )}
            </div>
          </div>
          <Input.Password
            size="small"
            placeholder={pub.token_set ? '输入新令牌覆盖当前配置' : '粘贴 GitHub 令牌（需要 repo 写权限）'}
            value={pubDraft.token}
            onChange={(e) => setPubDraft((p) => ({ ...p, token: e.target.value }))}
            aria-label="发布令牌"
          />
          <div className="grid grid-cols-2 gap-2.5">
            <div className="space-y-1">
              <label className="text-xs text-ink-5">发布仓（owner/name）</label>
              <Input
                size="small"
                value={pubDraft.repo}
                placeholder={pub.repo_default}
                onChange={(e) => setPubDraft((p) => ({ ...p, repo: e.target.value }))}
                aria-label="发布仓"
              />
            </div>
            <div className="space-y-1">
              <label className="text-xs text-ink-5">分支</label>
              <Input
                size="small"
                value={pubDraft.ref}
                placeholder={pub.ref_default}
                onChange={(e) => setPubDraft((p) => ({ ...p, ref: e.target.value }))}
                aria-label="发布分支"
              />
            </div>
          </div>
          <div className="flex justify-end">
            <Button
              size="small"
              type="primary"
              onClick={() => savePub.mutate()}
              disabled={!pubDirty || savePub.isPending}
            >
              {savePub.isPending ? '保存中…' : '保存发布配置'}
            </Button>
          </div>
        </div>
      </section>
    )
  }

  let body: ReactNode
  if (query.isPending) {
    body = <p className="py-8 text-center text-sm text-ink-5">正在读取设置…</p>
  } else if (query.isError) {
    body = (
      <div className="py-8 text-center text-sm text-ink-5">
        <p>设置读取失败：{getErrorMessage(query.error, '未知错误')}</p>
        <button
          type="button"
          className="mt-3 inline-flex h-7 items-center rounded-ctl border border-line bg-s1 px-2.5 text-xs text-ink-3 transition-colors hover:bg-s4"
          onClick={() => query.refetch()}
        >
          重试
        </button>
      </div>
    )
  } else if (switches.length === 0) {
    body = <p className="py-8 text-center text-sm text-ink-5">没有可管理的设置项</p>
  } else {
    const grouped = new Set(GROUPS.flatMap((g) => g.names))
    const rest = switches.filter((sw) => !grouped.has(sw.name)).map((sw) => sw.name)
    body = (
      <div className="space-y-4">
        {GROUPS.map((g) => renderGroup(g.title, g.names))}
        {rest.length > 0 && renderGroup('其他', rest)}
        {renderPublishSection()}
      </div>
    )
  }

  return (
    <Modal
      open={open}
      title="情报模块设置"
      onCancel={() => {
        if (save.isPending) return
        resetDraft()
        onClose()
      }}
      onOk={() => save.mutate()}
      okText="保存"
      cancelText="取消"
      okButtonProps={{ disabled: !dirty || save.isPending }}
      confirmLoading={save.isPending}
      width={640}
      destroyOnClose
    >
      {body}
    </Modal>
  )
}

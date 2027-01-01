import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate, useParams } from 'react-router-dom'
import { Alert, Button, Select } from 'antd'
import { Paperclip, Send, Sparkles, Square } from 'lucide-react'
import {
  chatApi,
  chatToolModule,
  prettyJSON,
  streamMessage,
  type ChatAttachmentMeta,
  type ChatToolStatus,
  type StreamEvent,
} from '@/api/chat'
import { llmApi } from '@/api/llm'
import { sentinelApi } from '@/api/sentinel'
import { useToast } from '@/components/ui/use-toast'
import { useConfirm } from '@/components/common/confirm-provider'
import { getErrorMessage } from '@/lib/errors'
import { useAuthStore } from '@/store/auth'
import { chatRuntimeOf, useChatStore } from '@/store/chat'
import { parseAutoPick, skillAutoPickFromMessages } from '@/components/settings/skillSignals'
import ConversationList from './components/ConversationList'
import ChatMessages from './components/ChatMessages'
import QuotaBadge from './components/QuotaBadge'

/**
 * 对话独立模块落地页（/chat 与 /chat/:id，侧栏第 2 项「对话」，紧跟总览）。
 *
 * 与旧 /sentinel/chat 工作台的本质差异（对话模块方案 §2.12）：
 *   - 会话号进 URL（useParams ＋ navigate），刷新不丢、深链可回；
 *   - 流式状态按会话号存进 zustand（store/chat），多会话并行生成、切换不打断
 *     ——旧工作台「正在生成，先停止或等待完成」的拦截不再存在；
 *   - 工具调用按模块分组渲染成可展开卡片，结果里的平台对象编号是可点击芯片；
 *   - AI 通过理解意图自行选择工具（load_skill 按意图加载技能），技能芯片标明
 *     选中原因三来源（手动指定 / 已按内容选用 / AI 按意图加载）。
 *
 * 高度口径：本页无页头标题与工作区页签，壳高 h-[calc(100vh-10rem)]（页头 52px
 * ＋内容区上下留白与页脚），窄窗口由 min-h 兜底出现滚动条。
 */

/** 未选会话时的运行态暂存键（首条消息发出即建会话，输入内容随迁） */
const NEW_CONV_KEY = '__new__'

const MAX_UPLOAD_FILES = 3
const PAGE_SIZE = 100

export default function ChatPage() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const qc = useQueryClient()
  const { toast } = useToast()
  const confirm = useConfirm()
  const { user } = useAuthStore()
  const isAdmin = (user?.role ?? 'viewer') === 'admin'

  const convs = useChatStore((s) => s.convs)

  const activeId = id ?? null
  const runtimeKey = activeId ?? NEW_CONV_KEY
  const rtRaw = useChatStore((s) => s.convs[runtimeKey])
  const rt = rtRaw ?? chatRuntimeOf(useChatStore.getState().convs, runtimeKey)
  const patch = useChatStore((s) => s.patch)

  /* ---------------- 会话列表（搜索 / 分页） ---------------- */

  const [q, setQ] = useState('')
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)

  // 标题检索 250ms 防抖，回到第一页
  useEffect(() => {
    const t = setTimeout(() => {
      setSearch(q.trim())
      setPage(1)
    }, 250)
    return () => clearTimeout(t)
  }, [q])

  const listQuery = useQuery({
    queryKey: ['chat', 'conversations', search, page],
    queryFn: () =>
      chatApi.listConversationPage({ q: search || undefined, page, page_size: PAGE_SIZE }),
    placeholderData: keepPreviousData,
  })
  const conversations = useMemo(() => listQuery.data?.items ?? [], [listQuery.data])

  // 默认选中＝列表第一项（置顶优先，与列表视觉一致——方案 R-C5 定案）
  useEffect(() => {
    if (!activeId && !listQuery.isLoading && conversations.length > 0) {
      navigate(`/chat/${conversations[0].id}`, { replace: true })
    }
  }, [activeId, listQuery.isLoading, conversations, navigate])

  /* ---------------- 当前会话详情 ---------------- */

  const detailQuery = useQuery({
    queryKey: ['chat', 'conversation', activeId],
    queryFn: () => chatApi.getConversation(activeId as string),
    enabled: !!activeId,
  })
  const serverMessages = useMemo(
    () => (detailQuery.data && detailQuery.data.conversation.id === activeId ? detailQuery.data.messages : []),
    [detailQuery.data, activeId],
  )
  const activeConv = detailQuery.data?.conversation

  // 绑定技能同步：只在切到另一个会话时同步一次（详见旧工作台同款注释——同会话内
  // 的重取不回盖下拉框，避免「手动选中」被上一条回答的自动选中闪回）
  const skillSyncedRef = useRef<string | null>(null)
  useEffect(() => {
    const data = detailQuery.data
    if (!data || data.conversation.id !== activeId || !activeId) return
    if (skillSyncedRef.current === activeId) return
    skillSyncedRef.current = activeId
    const cur = useChatStore.getState().convs[activeId]
    if (!cur?.streaming) {
      // 刷新 / 切回会话时从落库消息还原最近一次「选中原因」芯片
      const pick = skillAutoPickFromMessages(data.messages)
      patch(activeId, { skillId: data.conversation.skill_id || '', autoPick: pick })
    } else {
      patch(activeId, { skillId: data.conversation.skill_id || '' })
    }
  }, [detailQuery.data, activeId, patch])

  // 服务端落库确认：流结束后详情重取完成（dataUpdatedAt 晚于 endedAt）即清掉乐观态。
  // 内容相等性比对不可靠——客户端中途停止时服务端可能比本地草稿多收了几个 chunk——
  // 用时间戳判定「重取发生在流结束之后」更稳；重取失败（网络抖动）时乐观态保留，下次
  // 重取成功再清。error / lastSent 不清：错误气泡与重试入口要保持到下一次发送。
  useEffect(() => {
    if (!activeId) return
    const cur = convs[activeId]
    if (!cur || cur.streaming || !cur.pendingUser) return
    if (!detailQuery.isSuccess) return
    if (detailQuery.dataUpdatedAt < cur.endedAt) return
    useChatStore.getState().clearRound(activeId)
  }, [activeId, convs, detailQuery.isSuccess, detailQuery.dataUpdatedAt])

  /* ---------------- 技能下拉（所有角色可读目录） ---------------- */

  const skillsQuery = useQuery({
    queryKey: ['chat', 'skills'],
    queryFn: () => sentinelApi.skills(),
    staleTime: 60_000,
  })
  const skills = useMemo(
    () => (skillsQuery.data?.items ?? []).filter((s) => s.id),
    [skillsQuery.data],
  )

  /* ---------------- 模型能力 / 密钥状态（管理员可读设置视图） ----------------
   * settings:write 只有管理员有：普通用户看不到静态横幅，降级提示走流内错误
   * 气泡（ErrorBubble 里两种文案分开，不混成一条）。 */

  const llmQuery = useQuery({
    queryKey: ['chat', 'llm-view'],
    queryFn: llmApi.get,
    enabled: isAdmin,
    staleTime: 60_000,
    retry: false,
  })
  const modelKeyMissing =
    isAdmin &&
    !llmQuery.isLoading &&
    !llmQuery.isError &&
    !!llmQuery.data &&
    (llmQuery.data.source === 'none' ||
      (llmQuery.data.source === 'db' && !llmQuery.data.api_key_configured))
  const banners = useMemo(() => {
    let llmBanner: ReactNode = null
    if (isAdmin && !llmQuery.isLoading && !llmQuery.isError) {
      const view = llmQuery.data
      if (view) {
        if (modelKeyMissing) {
          llmBanner = (
            <Alert
              type="warning"
              showIcon
              message="未配置模型密钥"
              description={
                <div className="space-y-1.5">
                  <span className="block">
                    对话需要模型密钥：请在「设置 → 模型接入」完成配置后再发送消息。
                  </span>
                  <Button size="small" onClick={() => navigate('/settings?tab=llm')}>
                    前往模型接入
                  </Button>
                </div>
              }
            />
          )
        } else if (view.supports_tools === false) {
          llmBanner = (
            <Alert
              type="info"
              showIcon
              message="当前模型不支持工具调用，已切换纯文本模式"
              description="仍可正常问答；工具调用卡片、平台对象芯片与按意图加载技能在本会话不可用。换一个支持工具调用的模型可恢复完整能力。"
            />
          )
        } else if (view.supports_tools === null || view.supports_tools === undefined) {
          llmBanner = (
            <Alert
              type="info"
              showIcon
              message="模型工具能力尚未探测"
              description="在「设置 → 模型接入」点「测试连通」即可记录结论；未探测前对话按模型实际能力自动选择模式。"
            />
          )
        }
      }
    }
    return (
      <>
        {llmBanner}
        {activeId && detailQuery.isError && (
          <Alert
            type="error"
            showIcon
            message="会话加载失败"
            description={
              <div className="space-y-1.5 text-[11.5px]">
                <span className="break-all">{getErrorMessage(detailQuery.error, '会话不存在或无权访问')}</span>
                <span className="block text-muted-foreground">
                  会话按用户隔离：只能看到自己的对话。可以从左侧选择其他会话，或新建一个。
                </span>
                <Button size="small" onClick={() => navigate('/chat')}>返回对话列表</Button>
              </div>
            }
          />
        )}
      </>
    )
  }, [isAdmin, modelKeyMissing, llmQuery.data, llmQuery.isLoading, llmQuery.isError, activeId, detailQuery.isError, detailQuery.error, navigate])

  /* ---------------- 会话操作 ---------------- */

  const createMutation = useMutation({
    mutationFn: () => chatApi.createConversation({ skill_id: rt?.skillId || undefined }),
    onSuccess: (c) => {
      // 把未选会话时输入的草稿与附件迁到新会话
      const st = useChatStore.getState()
      st.patch(c.id, {
        input: st.convs[NEW_CONV_KEY]?.input ?? '',
        uploads: st.convs[NEW_CONV_KEY]?.uploads ?? [],
        skillId: rt?.skillId || '',
        skillSynced: true,
      })
      st.removeConv(NEW_CONV_KEY)
      skillSyncedRef.current = c.id
      qc.invalidateQueries({ queryKey: ['chat', 'conversations'] })
      navigate(`/chat/${c.id}`)
    },
    onError: (e: unknown) =>
      toast({ title: '新建对话失败', description: getErrorMessage(e), variant: 'destructive' }),
  })

  const renameConversation = async (convId: string, title: string) => {
    try {
      await chatApi.rename(convId, title)
      qc.invalidateQueries({ queryKey: ['chat', 'conversations'] })
      qc.invalidateQueries({ queryKey: ['chat', 'conversation', convId] })
    } catch (e) {
      toast({ title: '改名失败', description: getErrorMessage(e), variant: 'destructive' })
    }
  }

  const togglePin = async (convId: string, pinned: boolean) => {
    try {
      await chatApi.setPinned(convId, pinned)
      qc.invalidateQueries({ queryKey: ['chat', 'conversations'] })
    } catch (e) {
      toast({
        title: pinned ? '置顶失败' : '取消置顶失败',
        description: getErrorMessage(e),
        variant: 'destructive',
      })
    }
  }

  const deleteConversation = async (convId: string) => {
    const ok = await confirm({
      title: '删除这个会话？',
      description: '消息与工具调用记录会一并删除，不可恢复',
      confirmText: '删除',
      destructive: true,
    })
    if (!ok) return
    try {
      // 该会话若还在生成：先停流再删，避免流式回调继续写已删会话的运行态
      useChatStore.getState().abortStream(convId)
      await chatApi.remove(convId)
      useChatStore.getState().removeConv(convId)
      // 先从已缓存的列表页里摘掉这一行再失效重取：否则「默认选中第一项」的 effect
      // 会在重取完成前拿到旧数据，把刚删的会话又选回去（404 闪一下）
      qc.setQueriesData<{ items: { id: string }[]; total: number }>(
        { queryKey: ['chat', 'conversations'] },
        (old) =>
          old
            ? {
                ...old,
                items: old.items.filter((c) => c.id !== convId),
                total: Math.max(0, old.total - 1),
              }
            : old,
      )
      qc.invalidateQueries({ queryKey: ['chat', 'conversations'] })
      if (convId === activeId) navigate('/chat')
      toast({ title: '会话已删除' })
    } catch (e) {
      toast({ title: '删除失败', description: getErrorMessage(e), variant: 'destructive' })
    }
  }

  const changeSkill = (skillId: string) => {
    patch(runtimeKey, { skillId })
    if (activeId) {
      chatApi
        .patchConversation(activeId, { skill_id: skillId })
        .then(() => qc.invalidateQueries({ queryKey: ['chat', 'conversation', activeId] }))
        .catch(() => undefined)
    }
  }

  /* ---------------- 附件 ---------------- */

  const fileRef = useRef<HTMLInputElement | null>(null)
  const pickFiles = async (files: FileList | null) => {
    if (!files || files.length === 0) return
    const cur = useChatStore.getState().convs[runtimeKey]
    const room = MAX_UPLOAD_FILES - (cur?.uploads.length ?? 0)
    const list = Array.from(files).slice(0, Math.max(0, room))
    if (list.length === 0) {
      toast({ title: `最多 ${MAX_UPLOAD_FILES} 个附件`, variant: 'destructive' })
      return
    }
    for (const f of list) {
      try {
        const r = await chatApi.upload(f)
        const st = useChatStore.getState()
        const uploads = st.convs[runtimeKey]?.uploads ?? []
        st.patch(runtimeKey, { uploads: [...uploads, r] })
      } catch (e) {
        toast({ title: `${f.name} 解析失败`, description: getErrorMessage(e), variant: 'destructive' })
      }
    }
    if (fileRef.current) fileRef.current.value = ''
  }

  /* ---------------- 发送 / 停止 / 重试 ---------------- */

  const handleEvent = (convId: string, ev: StreamEvent) => {
    const st = useChatStore.getState()
    const p = ev.payload ?? {}
    switch (ev.type) {
      case 'skill.loaded': {
        const skill = typeof p.skill === 'string' ? p.skill : ''
        if (!skill) return
        const pick = parseAutoPick(p)
        st.patch(convId, { skillId: skill, autoPick: pick })
        // 按内容信号选中的技能写回会话绑定（刷新后下拉框仍显示实际用的那份）；
        // AI 按意图加载只对当轮生效，不改会话绑定（方案 §2.5）。
        if (pick && pick.source === 'signal') {
          chatApi.patchConversation(convId, { skill_id: skill }).catch(() => undefined)
        }
        return
      }
      case 'tool.pending': {
        const callId = typeof p.call_id === 'string' ? p.call_id : ''
        const tool = typeof p.tool === 'string' ? p.tool : ''
        if (!callId || !tool) return
        st.upsertTool(convId, {
          callId,
          tool,
          module: chatToolModule(tool),
          status: 'running',
          argsText: '',
          resultText: '',
          error: '',
          durationMs: 0,
          done: false,
        })
        return
      }
      case 'tool.call': {
        const callId = typeof p.call_id === 'string' ? p.call_id : ''
        if (!callId) return
        st.patchTool(convId, callId, { argsText: prettyJSON(p.args) })
        return
      }
      case 'tool.result': {
        const callId = typeof p.call_id === 'string' ? p.call_id : ''
        if (!callId) return
        st.patchTool(convId, callId, {
          status: (typeof p.status === 'string' ? p.status : 'ok') as ChatToolStatus,
          resultText: typeof p.result === 'string' ? p.result : prettyJSON(p.result),
          error: typeof p.error === 'string' ? p.error : '',
          durationMs: typeof p.duration_ms === 'number' ? p.duration_ms : 0,
          done: true,
        })
        return
      }
      case 'message.delta': {
        const delta = typeof p.delta === 'string' ? p.delta : ''
        if (delta) st.appendDraft(convId, delta)
        return
      }
      case 'message.done': {
        const usage = p.usage as { in?: number; out?: number } | undefined
        if (usage) st.patch(convId, { usage: { in: usage.in ?? 0, out: usage.out ?? 0 } })
        return
      }
      case 'run.finished': {
        const quota = p.quota as { used?: number; limit?: number } | undefined
        if (quota && typeof quota.used === 'number' && typeof quota.limit === 'number') {
          st.patch(convId, { quota: { used: quota.used, limit: quota.limit } })
        }
        return
      }
      case 'error': {
        const msg = typeof p.message === 'string' ? p.message : '生成失败'
        st.patch(convId, { error: msg })
        return
      }
      default:
        return
    }
  }

  const send = async (override?: { content: string; uploadIds: string[] }) => {
    const key = activeId ?? NEW_CONV_KEY
    const st = useChatStore.getState()
    const cur = st.convs[key]
    if (cur?.streaming) return

    const content = (override?.content ?? cur?.input ?? '').trim()
    const uploads = cur?.uploads ?? []
    const uploadIds =
      override?.uploadIds ?? uploads.map((u) => u.id).filter((x): x is string => !!x)
    const skillId = cur?.skillId ?? ''
    if (!content) {
      if (uploads.length > 0) {
        toast({ title: '附件不能单独发送，请附上说明或问题', variant: 'destructive' })
      }
      return
    }

    // 没有会话先建一个（避免堆空壳：只有真的发消息才建）
    let convId = activeId
    if (!convId) {
      try {
        const c = await chatApi.createConversation({ skill_id: skillId || undefined })
        convId = c.id
        const latest = useChatStore.getState()
        latest.patch(c.id, {
          input: latest.convs[NEW_CONV_KEY]?.input === content ? '' : (latest.convs[NEW_CONV_KEY]?.input ?? ''),
          uploads: [],
          skillId,
          skillSynced: true,
          quota: latest.convs[NEW_CONV_KEY]?.quota ?? null,
        })
        latest.removeConv(NEW_CONV_KEY)
        skillSyncedRef.current = c.id
        qc.invalidateQueries({ queryKey: ['chat', 'conversations'] })
        navigate(`/chat/${c.id}`, { replace: true })
      } catch (e) {
        toast({ title: '新建对话失败', description: getErrorMessage(e), variant: 'destructive' })
        return
      }
    }
    const target = convId

    const controller = new AbortController()
    const fresh = useChatStore.getState()
    fresh.beginRound(target, controller)
    const pendingAttachments: ChatAttachmentMeta[] = uploads.map((u) => ({
      id: u.id,
      name: u.name,
      size: u.size,
      kind: u.kind,
    }))
    fresh.patch(target, {
      pendingUser: content,
      pendingAttachments,
      lastSent: { content, uploadIds, skillId },
      // 正常发送清空输入框；重试（override）不动输入框里正在编辑的内容
      input: override ? (cur?.input ?? '') : '',
      uploads: [],
    })
    if (key !== target) fresh.removeConv(key)

    try {
      await streamMessage(
        target,
        { content, skill_id: skillId || undefined, upload_ids: uploadIds },
        (ev) => handleEvent(target, ev),
        controller.signal,
      )
    } catch (e) {
      if ((e as Error).name !== 'AbortError') {
        useChatStore
          .getState()
          .patch(target, { error: getErrorMessage(e, '生成失败，请稍后重试') })
      }
    } finally {
      useChatStore.getState().endRound(target)
      qc.invalidateQueries({ queryKey: ['chat', 'conversation', target] })
      qc.invalidateQueries({ queryKey: ['chat', 'conversations'] })
      qc.invalidateQueries({ queryKey: ['chat', 'skills', 'usage'] })
    }
  }

  const retry = () => {
    const last = useChatStore.getState().convs[runtimeKey]?.lastSent
    if (!last || !activeId) return
    void send({ content: last.content, uploadIds: last.uploadIds })
  }

  const stop = () => useChatStore.getState().abortStream(runtimeKey)

  /* ---------------- 渲染 ---------------- */

  const streamingIds = useMemo(
    () => new Set(Object.entries(convs).filter(([, r]) => r.streaming).map(([cid]) => cid)),
    [convs],
  )
  const currentSkill = skills.find((s) => s.id === rt?.skillId)
  const inputText = rt?.input ?? ''

  return (
    <div className="flex h-[calc(100vh-10rem)] min-h-[520px] overflow-hidden rounded-xl border border-border bg-card text-foreground">
      <ConversationList
        items={conversations}
        total={listQuery.data?.total ?? 0}
        page={page}
        pageSize={PAGE_SIZE}
        loading={listQuery.isLoading}
        error={listQuery.isError ? listQuery.error : null}
        onRetry={() => listQuery.refetch()}
        activeId={activeId}
        streamingIds={streamingIds}
        q={q}
        onQChange={setQ}
        onPageChange={setPage}
        onSelect={(cid) => {
          navigate(`/chat/${cid}`)
        }}
        onCreate={() => createMutation.mutate()}
        creating={createMutation.isPending}
        onRename={(cid, title) => void renameConversation(cid, title)}
        onDelete={(c) => void deleteConversation(c.id)}
        onTogglePin={(c) => void togglePin(c.id, !c.pinned_at)}
        footer={
          <div className="flex flex-wrap items-center gap-1.5 text-[10px] text-muted-foreground">
            <span className="truncate">
              {activeConv?.model ? `模型 ${activeConv.model}` : '模型由「设置 → 模型接入」决定'}
            </span>
            <QuotaBadge quota={rt?.quota ?? null} className="ml-auto" />
          </div>
        }
      />

      {/* ---------------- 主区 ---------------- */}
      <section className="flex min-w-0 flex-1 flex-col">
        <header className="flex shrink-0 items-center gap-2 border-b border-border px-4 py-2">
          <span className="truncate text-[12.5px] font-medium">
            {activeConv?.title || (activeId ? '对话' : '新对话')}
          </span>
          {rt?.streaming && (
            <span className="flex items-center gap-1 text-[10.5px] text-muted-foreground">
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-primary" /> 生成中
            </span>
          )}
          <span className="ml-auto flex items-center gap-2">
            <Select
              size="small"
              className="w-[220px]"
              aria-label="审计技能"
              placeholder="不指定则按内容自动匹配"
              allowClear
              status={skillsQuery.isError ? 'error' : undefined}
              loading={skillsQuery.isLoading}
              notFoundContent={
                skillsQuery.isError ? (
                  <div className="flex items-center gap-2 text-[12px]">
                    <span className="text-muted-foreground">技能库加载失败</span>
                    <Button
                      size="small"
                      type="link"
                      className="!px-0"
                      onClick={() => skillsQuery.refetch()}
                    >
                      重试
                    </Button>
                  </div>
                ) : (
                  <span className="text-[12px] text-muted-foreground">
                    没有启用的技能，去代码审计「技能库」新建
                  </span>
                )
              }
              value={rt?.skillId || undefined}
              onChange={(v) => changeSkill(v ?? '')}
              options={skills.map((s) => ({ value: s.id, label: `${s.name} ${s.version}` }))}
              suffixIcon={<Sparkles size={12} className="text-muted-foreground" />}
            />
          </span>
        </header>

        <ChatMessages
          messages={serverMessages}
          loading={detailQuery.isLoading}
          runtime={rt}
          skill={currentSkill}
          banners={banners}
          sampleDisabled={modelKeyMissing}
          onRetry={retry}
          onPickSample={(t) => patch(runtimeKey, { input: t })}
        />

        {/* 输入区 */}
        <div className="shrink-0 border-t border-border p-3">
          <div className="rounded-xl border border-border bg-background focus-within:border-primary/60">
            <textarea
              disabled={modelKeyMissing}
              className="max-h-[180px] min-h-[62px] w-full resize-y bg-transparent px-3 py-2 text-[13px] leading-relaxed outline-none placeholder:text-muted-foreground"
              placeholder="问漏洞情报、查资产、审代码——AI 会自己选工具。Enter 发送，Shift+Enter 换行。"
              aria-label="消息输入框"
              value={inputText}
              onChange={(e) => patch(runtimeKey, { input: e.target.value })}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !e.shiftKey) {
                  e.preventDefault()
                  void send()
                }
              }}
            />
            <div className="flex items-center gap-1.5 border-t border-border/60 px-2 py-1.5">
              <input
                ref={fileRef}
                type="file"
                multiple
                className="hidden"
                onChange={(e) => void pickFiles(e.target.files)}
              />
              <Button
                size="small"
                type="text"
                aria-label="上传附件"
                icon={<Paperclip size={14} />}
                disabled={modelKeyMissing}
                onClick={() => fileRef.current?.click()}
              />
              {!!rt?.uploads.length && (
                <span className="text-[10px] text-muted-foreground">
                  {rt.uploads.length} 个附件待发送
                </span>
              )}
              <span className="text-[10px] text-muted-foreground">
                附件由服务端解析（zip 列目录 ＋ 抽可疑点），摘要随消息注入
              </span>
              <div className="ml-auto flex items-center gap-1.5">
                {rt?.streaming ? (
                  <Button size="small" danger icon={<Square size={12} />} onClick={stop}>
                    停止
                  </Button>
                ) : (
                  <Button
                    size="small"
                    type="primary"
                    icon={<Send size={12} />}
                    disabled={modelKeyMissing || (!inputText.trim() && !(rt?.uploads.length ?? 0))}
                    onClick={() => void send()}
                  >
                    发送
                  </Button>
                )}
              </div>
            </div>
          </div>
        </div>
      </section>
    </div>
  )
}

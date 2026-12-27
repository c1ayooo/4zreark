import { useEffect, useState, type KeyboardEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button, Drawer, Input, Skeleton } from 'antd'
import { CornerDownLeft, Pencil, StickyNote, Trash2 } from 'lucide-react'
import { getErrorMessage } from '@/lib/errors'
import { formatDate } from '@/lib/utils'
import { useToast } from '@/components/ui/use-toast'
import { useConfirm } from '@/components/common/confirm-provider'
import EmptyState from '@/components/common/EmptyState'
import ErrorPanel from '@/components/common/ErrorPanel'
import { siteNotesApi, type SiteNote } from '@/api/siteNotes'
import { useAuthStore } from '@/store/auth'

// 单条上限与后端 NoteContentMaxLen 一致（service/site_note_service.go）。
const NOTE_MAX_LEN = 2000

/** 归属判定：本人可改删；admin 额外可删任意条（ask 定案，编辑不放开）。 */
function ownNote(user: { id?: string } | null, note: SiteNote) {
  return !!user?.id && !!note.user_id && note.user_id === user.id
}

/**
 * 站点笔记抽屉（UI-DESIGN §6.14）：站点详情页头部「笔记」动作打开。
 * 时间线按时间正序（后端排序）；底部撰写框 Ctrl/⌘+Enter 或按钮提交；
 * 笔记是项目共享数据，署名只作追溯，不按用户隔离。
 */
export default function SiteNoteDrawer({
  open,
  siteId,
  onClose,
}: {
  open: boolean
  siteId: number | null
  onClose: () => void
}) {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const user = useAuthStore((s) => s.user)
  const isAdmin = user?.role === 'admin'

  const [draft, setDraft] = useState('')
  const [editingId, setEditingId] = useState<number | null>(null)
  const [editingText, setEditingText] = useState('')

  const notesQuery = useQuery({
    queryKey: ['site-notes', siteId],
    queryFn: () => siteNotesApi.list(siteId!),
    enabled: open && siteId != null,
  })
  const notes = notesQuery.data?.data.items ?? []

  useEffect(() => {
    // 关闭即丢弃未提交的草稿与编辑态，下次打开从干净状态开始。
    if (!open) {
      setDraft('')
      setEditingId(null)
      setEditingText('')
    }
  }, [open])

  const invalidate = () => queryClient.invalidateQueries({ queryKey: ['site-notes', siteId] })

  const createMutation = useMutation({
    mutationFn: () => siteNotesApi.create(siteId!, draft),
    onSuccess: () => {
      setDraft('')
      toast({ title: '笔记已发表' })
      invalidate()
    },
    onError: (e) => toast({ title: getErrorMessage(e, '发表失败'), variant: 'destructive' }),
  })

  const updateMutation = useMutation({
    mutationFn: (id: number) => siteNotesApi.update(id, editingText),
    onSuccess: () => {
      setEditingId(null)
      setEditingText('')
      toast({ title: '笔记已更新' })
      invalidate()
    },
    onError: (e) => toast({ title: getErrorMessage(e, '更新失败'), variant: 'destructive' }),
  })

  const deleteMutation = useMutation({
    mutationFn: (id: number) => siteNotesApi.remove(id),
    onSuccess: () => {
      toast({ title: '笔记已删除' })
      invalidate()
    },
    onError: (e) => toast({ title: getErrorMessage(e, '删除失败'), variant: 'destructive' }),
  })

  const submitDraft = () => {
    const content = draft.trim()
    if (!content || createMutation.isPending) return
    createMutation.mutate()
  }

  const startEdit = (note: SiteNote) => {
    setEditingId(note.id)
    setEditingText(note.content)
  }

  const removeNote = async (note: SiteNote) => {
    if (deleteMutation.isPending) return
    const ok = await confirm({
      title: '删除这条笔记？',
      description: '删除后不可恢复。',
      destructive: true,
      confirmText: '删除',
    })
    if (ok) deleteMutation.mutate(note.id)
  }

  const submitEdit = () => {
    const content = editingText.trim()
    if (!content || editingId == null || updateMutation.isPending) return
    updateMutation.mutate(editingId)
  }

  const onKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>, submit: () => void) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      e.preventDefault()
      submit()
    }
  }

  return (
    <Drawer
      title="站点笔记"
      width={480}
      open={open}
      onClose={onClose}
      destroyOnClose
      footer={
        <div className="space-y-2">
          <Input.TextArea
            placeholder="记录一条观察…"
            value={draft}
            maxLength={NOTE_MAX_LEN}
            autoSize={{ minRows: 2, maxRows: 6 }}
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => onKeyDown(e, submitDraft)}
          />
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1 text-xs text-ink-6">
              <CornerDownLeft className="h-3 w-3" aria-hidden />
              Ctrl / ⌘ + Enter 发表
            </span>
            <Button
              type="primary"
              size="small"
              disabled={!draft.trim()}
              loading={createMutation.isPending}
              onClick={submitDraft}
            >
              发表
            </Button>
          </div>
        </div>
      }
    >
      {notesQuery.isError ? (
        <ErrorPanel error={notesQuery.error} title="笔记加载失败" onRetry={() => notesQuery.refetch()} />
      ) : notesQuery.isPending ? (
        <div className="space-y-3 py-2">
          <Skeleton active paragraph={{ rows: 2 }} />
          <Skeleton active paragraph={{ rows: 1 }} />
        </div>
      ) : notes.length === 0 ? (
        <EmptyState
          icon={StickyNote}
          className="mt-6"
          title="还没有笔记"
          description="记录第一条观察，作为这个站点的时间线起点。"
        />
      ) : (
        <div>
          {notes.map((note) => {
            const mine = ownNote(user, note)
            const edited = note.updated_at !== note.created_at
            const editing = editingId === note.id
            return (
              <div key={note.id} className="group relative py-3 pl-5 first:pt-1">
                {/* 时间线节点：竖线（最后一条止于圆点）+ 圆点，走中性令牌不引第二套色 */}
                <span
                  aria-hidden
                  className="absolute left-0 top-[21px] bottom-0 w-px bg-line group-last:hidden"
                />
                <span
                  aria-hidden
                  className="absolute left-[-2.5px] top-[18px] h-[6px] w-[6px] rounded-full border border-line-strong bg-s4"
                />
                {editing ? (
                  <div className="space-y-2">
                    <Input.TextArea
                      value={editingText}
                      maxLength={NOTE_MAX_LEN}
                      autoSize={{ minRows: 2, maxRows: 8 }}
                      onChange={(e) => setEditingText(e.target.value)}
                      onKeyDown={(e) => onKeyDown(e, submitEdit)}
                    />
                    <div className="flex justify-end gap-2">
                      <Button size="small" onClick={() => setEditingId(null)}>
                        取消
                      </Button>
                      <Button
                        type="primary"
                        size="small"
                        disabled={!editingText.trim() || editingText.trim() === note.content}
                        loading={updateMutation.isPending}
                        onClick={submitEdit}
                      >
                        保存
                      </Button>
                    </div>
                  </div>
                ) : (
                  <>
                    <p className="whitespace-pre-wrap break-words text-[13px] leading-relaxed text-ink-2">
                      {note.content}
                    </p>
                    <div className="mt-1.5 flex items-center gap-2 text-xs text-ink-5">
                      <span className="text-ink-4">{note.author_name?.trim() || 'system'}</span>
                      <span>{formatDate(note.created_at)}</span>
                      {edited && (
                        <span className="rounded border border-line px-1 py-px text-[10px] leading-none text-ink-5">
                          已编辑
                        </span>
                      )}
                      {(mine || isAdmin) && (
                        <span className="ml-auto flex items-center gap-1 opacity-0 transition-opacity group-hover:opacity-100">
                          {mine && (
                            <button
                              type="button"
                              title="编辑"
                              className="inline-flex h-6 w-6 items-center justify-center rounded-ctl text-ink-5 hover:bg-s3 hover:text-ink-2"
                              onClick={() => startEdit(note)}
                            >
                              <Pencil className="h-3.5 w-3.5" aria-hidden />
                            </button>
                          )}
                          <button
                            type="button"
                            title="删除"
                            className="inline-flex h-6 w-6 items-center justify-center rounded-ctl text-ink-5 hover:bg-s3 hover:text-poison-text"
                            onClick={() => removeNote(note)}
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden />
                          </button>
                        </span>
                      )}
                    </div>
                  </>
                )}
              </div>
            )
          })}
        </div>
      )}
    </Drawer>
  )
}

import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Button,
  Card,
  Drawer,
  Form,
  Input,
  Popconfirm,
  Select,
  Skeleton,
  Switch,
  Tag,
  Upload as AntUpload,
} from 'antd'
import { Pencil, Plus, Sparkles, Trash2, Upload } from 'lucide-react'
import { chatApi, type SkillInput, type SkillItem } from '@/api/chat'
import ErrorPanel from '@/components/common/ErrorPanel'
import { asStringList, normalizeSignals, validateSignals } from './skillSignals'
import { useToast } from '@/components/ui/use-toast'

/**
 * 审计技能库：技能库页（/sentinel/skills）与 AI 对话页「技能库」页内页签共用。
 *
 * 技能 = 一段检查清单 + 检索顺序 + 一组信号，注入时只影响「看什么、按什么顺序看」，
 * 不改变工具权限。按需调用、没有默认技能：
 *   - 技能自带的信号是确定性选择器的唯一依据：词信号命中代码文本、路径信号命中变更文件路径，
 *     至少命中两个信号才会自动注入；没有信号的技能只能手动指定；
 *   - 对话按会话绑定 / 请求点名 / 消息信号命中注入，提交判定按代码内容做信号匹配，两条路都没有兜底。
 * 编辑抽屉里的信号在提交前按后端口径整理（去空白 / 小写 / 去重）并校验上限，错误就地显示。
 */
export function SkillLibraryPanel() {
  const { toast } = useToast()
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)
  const [editing, setEditing] = useState<SkillItem | null>(null)
  const [form] = Form.useForm<SkillInput>()

  const listQuery = useQuery({
    queryKey: ['chat', 'skills', 'manage'],
    queryFn: chatApi.listSkillsManage,
  })

  // 技能卡上的调用次数：取自调用记录（skill_usage）的按技能汇总。只要汇总，明细不分页，page_size 取 1。
  const usageQuery = useQuery({
    queryKey: ['chat', 'skills', 'usage', 'summary'],
    queryFn: () => chatApi.skillUsage({ page: 1, page_size: 1 }),
  })

  // 一次失效覆盖技能目录、管理视图与调用记录：三者的 queryKey 都以 ['chat','skills'] 开头
  const invalidate = () => qc.invalidateQueries({ queryKey: ['chat', 'skills'] })

  const save = useMutation({
    mutationFn: (body: SkillInput) => chatApi.saveSkill(body),
    onSuccess: () => {
      toast({ title: '技能已保存' })
      setOpen(false)
      setEditing(null)
      invalidate()
    },
    onError: (e: Error) => toast({ title: '保存失败', description: e.message, variant: 'destructive' }),
  })

  const remove = useMutation({
    mutationFn: (id: string) => chatApi.deleteSkill(id),
    onSuccess: () => {
      toast({ title: '技能已删除' })
      invalidate()
    },
    onError: (e: Error) => toast({ title: '删除失败', description: e.message, variant: 'destructive' }),
  })

  // 导入：.json / .yaml / .md 三种格式都走同一个解析器，导入恒新建（不覆盖内置技能）。
  const importFile = useMutation({
    mutationFn: (file: File) => chatApi.importSkill(file),
    onSuccess: (res) => {
      const failed = res.failed?.length ?? 0
      toast({
        title: `已导入 ${res.items.length} 个技能`,
        description: failed > 0 ? `${failed} 条失败：${res.failed.join('；')}` : undefined,
      })
      invalidate()
    },
    onError: (e: Error) => toast({ title: '导入失败', description: e.message, variant: 'destructive' }),
  })

  useEffect(() => {
    if (!open) return
    if (editing) {
      form.setFieldsValue({
        id: editing.id,
        name: editing.name,
        version: editing.version,
        desc: editing.desc,
        prompt: editing.prompt ?? '',
        checks: editing.checks,
        vuln_classes: editing.vuln_classes,
        enabled: editing.enabled,
        sort: editing.sort,
        signals: asStringList(editing.signals),
        path_signals: asStringList(editing.path_signals),
      })
    } else {
      form.resetFields()
      form.setFieldsValue({
        version: 'v1.0',
        enabled: true,
        checks: 0,
        sort: 99,
        signals: [],
        path_signals: [],
      })
    }
  }, [open, editing, form])

  const items = listQuery.data ?? []

  const openCreate = () => {
    setEditing(null)
    setOpen(true)
  }
  const openEdit = (s: SkillItem) => {
    setEditing(s)
    setOpen(true)
  }

  const summary = usageQuery.data?.summary
  const callsBySkill = new Map((summary?.by_skill ?? []).map((b) => [b.skill_id, b.calls]))
  // by_skill 只列调用最多的前 10 个技能：榜外的技能在这里查不到，不能当成 0 次。
  // 只有「各技能调用数之和 ≥ 总调用数」时榜单才完整，这时查不到才真的是 0。
  const rankedAll =
    !!summary && summary.by_skill.reduce((n, b) => n + b.calls, 0) >= summary.total
  const callsText = (id: string) => {
    if (usageQuery.isLoading) return '…'
    if (usageQuery.isError || !summary) return '—'
    const calls = callsBySkill.get(id)
    if (calls !== undefined) return String(calls)
    return rankedAll ? '0' : '—'
  }

  return (
    <div className="space-y-3">
      <Card
        title={
          <div className="flex flex-col gap-1">
            <span className="flex items-center gap-2">
              <Sparkles size={14} /> 审计技能库
              <Tag className="border-border bg-muted text-[10px]">{items.length} 个</Tag>
            </span>
            <span className="text-xs font-normal leading-relaxed text-muted-foreground">
              技能是注入给模型的检查清单与顺序，不改变工具权限；按内容信号自动匹配或手动指定，没有默认技能。
              内置技能可改不可删（可停用）。
            </span>
          </div>
        }
        extra={
          <div className="flex items-center gap-1.5">
            <AntUpload
              accept=".json,.yaml,.yml,.md,.txt"
              showUploadList={false}
              beforeUpload={(file) => {
                importFile.mutate(file as File)
                return false
              }}
            >
              <Button size="small" icon={<Upload size={13} />} loading={importFile.isPending}>
                导入
              </Button>
            </AntUpload>
            <Button size="small" type="primary" icon={<Plus size={13} />} onClick={openCreate}>
              新建技能
            </Button>
          </div>
        }
      >
        {usageQuery.isError && (
          <div className="mb-3">
            <ErrorPanel error={usageQuery.error} onRetry={() => usageQuery.refetch()} title="调用次数加载失败" />
          </div>
        )}

        {listQuery.isError ? (
          <ErrorPanel error={listQuery.error} onRetry={() => listQuery.refetch()} title="技能库加载失败" />
        ) : listQuery.isLoading ? (
          <Skeleton active paragraph={{ rows: 6 }} title={false} />
        ) : items.length === 0 ? (
          <p className="text-[12px] text-muted-foreground">还没有技能，点右上角新建或导入。</p>
        ) : (
          <div className="divide-y divide-border">
            {items.map((s) => {
              // 没有任何信号的技能永远不会被自动选中，只能靠点名或会话绑定注入
              const noSignal = asStringList(s.signals).length === 0 && asStringList(s.path_signals).length === 0
              return (
                <div key={s.id} className="flex flex-wrap items-center gap-2 py-2.5">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[12.5px] font-medium text-foreground">{s.name}</span>
                      <span className="font-mono text-[10px] text-muted-foreground">{s.version}</span>
                      {s.builtin && (
                        <Tag className="m-0 border-border bg-muted text-[9.5px] text-muted-foreground">内置</Tag>
                      )}
                      {noSignal && (
                        <Tag
                          className="m-0 border-border bg-muted text-[9.5px] text-muted-foreground"
                          title="没有声明信号，不会被自动选中"
                        >
                          仅手动指定
                        </Tag>
                      )}
                      {!s.enabled && (
                        <Tag className="m-0 border-transparent bg-zinc-500 text-[9.5px] text-white">已停用</Tag>
                      )}
                    </div>
                    <div className="mt-0.5 line-clamp-2 text-[11px] leading-relaxed text-muted-foreground">
                      {s.desc || '（无描述）'}
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-1">
                      <span className="text-[10px] text-muted-foreground">{s.checks} 项检查</span>
                      <span
                        className="text-[11px] text-muted-foreground"
                        title="取自调用记录：对话与提交判定每次注入该技能，各记一条"
                      >
                        调用 {callsText(s.id)} 次
                      </span>
                      {s.vuln_classes?.slice(0, 4).map((v) => (
                        <Tag key={v} className="m-0 border-border bg-background font-mono text-[9px]">
                          {v}
                        </Tag>
                      ))}
                    </div>
                  </div>

                  <div className="flex items-center gap-1">
                    <Button
                      size="small"
                      type="text"
                      aria-label={`编辑 ${s.name}`}
                      icon={<Pencil size={12} />}
                      onClick={() => openEdit(s)}
                    />
                    <Popconfirm
                      title="删除这个技能？"
                      disabled={s.builtin}
                      okText="删除"
                      cancelText="取消"
                      onConfirm={() => remove.mutate(s.id)}
                    >
                      <Button
                        size="small"
                        type="text"
                        danger
                        aria-label={`删除 ${s.name}`}
                        disabled={s.builtin}
                        icon={<Trash2 size={12} />}
                      />
                    </Popconfirm>
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </Card>

      <Drawer
        title={editing ? `编辑技能 · ${editing.name}` : '新建技能'}
        width={560}
        open={open}
        onClose={() => {
          setOpen(false)
          setEditing(null)
        }}
        extra={
          <Button type="primary" loading={save.isPending} onClick={() => form.submit()}>
            保存
          </Button>
        }
      >
        <Form
          form={form}
          layout="vertical"
          onFinish={(v) =>
            save.mutate({ ...v, signals: normalizeSignals(v.signals), path_signals: normalizeSignals(v.path_signals) })
          }
        >
          <Form.Item name="id" hidden>
            <Input />
          </Form.Item>
          <div className="grid grid-cols-2 gap-3">
            <Form.Item
              name="name"
              label="名称"
              rules={[{ required: true, message: '请输入名称' }]}
            >
              <Input placeholder="如：Java 反序列化审计" />
            </Form.Item>
            <Form.Item name="version" label="版本">
              <Input placeholder="v1.0" />
            </Form.Item>
          </div>
          <Form.Item name="desc" label="一句话描述">
            <Input placeholder="readObject / XMLDecoder / gadget 链检索顺序" />
          </Form.Item>
          <Form.Item
            name="signals"
            label="词信号（命中提交内容与代码文本）"
            rules={[{ validator: (_rule, value) => signalValidator(value, '词信号') }]}
          >
            <Select
              mode="tags"
              tokenSeparators={[',', '，']}
              notFoundContent={null}
              placeholder="如 readObject、反序列化、unserialize"
            />
          </Form.Item>
          <Form.Item
            name="path_signals"
            label="路径信号（命中变更文件路径）"
            rules={[{ validator: (_rule, value) => signalValidator(value, '路径信号') }]}
            extra="至少命中两个信号才会自动选中；没有信号的技能只能手动指定"
          >
            <Select
              mode="tags"
              tokenSeparators={[',', '，']}
              notFoundContent={null}
              placeholder="如 *.java、pom.xml、/controller/"
            />
          </Form.Item>
          <Form.Item
            name="prompt"
            label="检查项（会原文注入系统提示）"
            rules={[{ required: true, message: '检查项不能为空' }]}
            extra="建议用 1. 2. 3. 编号，模型会按顺序检索；命中即停的写法能减少无关展开。"
          >
            <Input.TextArea rows={10} placeholder={'按以下顺序检查：\n1. …\n2. …'} />
          </Form.Item>
          <div className="grid grid-cols-2 gap-3">
            <Form.Item name="checks" label="检查项条数（0 = 自动按编号行统计）">
              <Input type="number" />
            </Form.Item>
            <Form.Item name="sort" label="排序（越小越靠前）">
              <Input type="number" />
            </Form.Item>
          </div>
          <Form.Item name="vuln_classes" label="关联漏洞类型（可选，便于筛选）">
            <Select
              mode="tags"
              placeholder="DESERIALIZATION / INJECTION / …"
              options={[
                'DESERIALIZATION', 'TYPE_CONFUSION', 'INJECTION', 'AUTH_BYPASS',
                'PRIV_ESC', 'SSRF', 'PATH_TRAVERSAL', 'OOB_READ', 'OOB_WRITE',
                'BUFFER_OVERFLOW', 'INTEGER_OVERFLOW', 'INFO_LEAK', 'OTHER',
              ].map((v) => ({ value: v, label: v }))}
            />
          </Form.Item>
          <Form.Item name="enabled" label="启用" valuePropName="checked">
            <Switch />
          </Form.Item>
        </Form>
      </Drawer>
    </div>
  )
}

/** 表单校验：按后端同口径整理后查上限。抽屉里空格、大小写的差异在提交时统一，不在这里报错。 */
function signalValidator(value: unknown, label: string): Promise<void> {
  const err = validateSignals(normalizeSignals(value), label)
  return err ? Promise.reject(new Error(err)) : Promise.resolve()
}

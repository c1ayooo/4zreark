import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button, Card, Input, Popconfirm, Switch, Tag } from 'antd'
import { KeyRound, Plus, RefreshCw, Trash2 } from 'lucide-react'
import { getErrorMessage } from '@/lib/errors'
import { useToast } from '@/components/ui/use-toast'
import { formatDate } from '@/lib/utils'
import { githubTokensApi, GitHubToken, RepoTokenStatus } from '@/api/githubTokens'

// 卡片标题：主标题 + 说明小字，与设置页其他 tab 一致。
function cardTitle(title: string, desc: string) {
  return (
    <div className="flex flex-col gap-1">
      <span>{title}</span>
      <span className="text-xs font-normal leading-relaxed text-muted-foreground">{desc}</span>
    </div>
  )
}

function quotaText(t: GitHubToken) {
  if (!t.enabled) return '—'
  if (t.rate_remaining < 0) return '未采集'
  return `${t.rate_remaining}/${t.rate_limit}`
}

/** 仓库访问令牌来源徽标文案（source 枚举与后端 RepoTokenDisplay 返回一一对应）。 */
const repoTokenSourceText: Record<Exclude<RepoTokenStatus['source'], ''>, string> = {
  env_zre: '环境变量 ZRE_GITHUB_TOKEN',
  env_ghenv: 'github.env',
  db: '库内',
}

export function GitHubTokenPanel() {
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const [name, setName] = useState('')
  const [token, setToken] = useState('')
  // 仓库访问令牌：已配置时展示 masked，「更换」进入编辑态输入新值
  const [repoInput, setRepoInput] = useState('')
  const [repoEditing, setRepoEditing] = useState(false)

  // 互通两处视图的失效口径：设置页池列表（['github-tokens'] 前缀，含本页
  // repo-token 状态查询）＋ 代码泄露页只读配额卡（LEAK_OPS_KEY 前缀，
  // 那边另有 60s refetchInterval 兜底）。
  const invalidateTokens = () => {
    queryClient.invalidateQueries({ queryKey: ['github-tokens'] })
    queryClient.invalidateQueries({ queryKey: ['github-leak-ops'] })
  }

  const tokensQuery = useQuery({
    queryKey: ['github-tokens'],
    queryFn: () => githubTokensApi.list(),
  })
  // repo-token 状态挂在 ['github-tokens'] 前缀之下，上面的前缀失效会一并刷新
  const repoQuery = useQuery({
    queryKey: ['github-tokens', 'repo-token'],
    queryFn: () => githubTokensApi.repoToken(),
  })
  const items: GitHubToken[] = tokensQuery.data?.data?.items ?? []
  const repo = repoQuery.data?.data
  const repoSourceIsEnv = repo?.configured && (repo.source === 'env_zre' || repo.source === 'env_ghenv')

  // —— 卡二：检索 Token 池 ——
  const add = useMutation({
    mutationFn: () => githubTokensApi.add({ label: name.trim() || undefined, token: token.trim() }),
    onSuccess: () => {
      toast({ title: 'Token 已添加' })
      setName('')
      setToken('')
      invalidateTokens()
    },
    onError: (e: unknown) =>
      toast({ title: '添加失败', description: getErrorMessage(e), variant: 'destructive' }),
  })

  const remove = useMutation({
    mutationFn: (id: string) => githubTokensApi.remove(id),
    onSuccess: () => {
      toast({ title: 'Token 已删除' })
      invalidateTokens()
    },
    onError: (e: unknown) =>
      toast({ title: '删除失败', description: getErrorMessage(e), variant: 'destructive' }),
  })

  const setEnabled = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      githubTokensApi.setEnabled(id, enabled),
    onSuccess: () => {
      toast({ title: '已更新启停状态' })
      invalidateTokens()
    },
    onError: (e: unknown) =>
      toast({ title: '更新失败', description: getErrorMessage(e), variant: 'destructive' }),
  })

  const refreshAll = useMutation({
    mutationFn: () => githubTokensApi.refreshAll(),
    onSuccess: () => {
      toast({ title: '配额已刷新' })
      invalidateTokens()
    },
    onError: (e: unknown) =>
      toast({ title: '刷新失败', description: getErrorMessage(e), variant: 'destructive' }),
  })

  const submit = () => {
    if (!token.trim()) return
    add.mutate()
  }

  // —— 卡一：仓库访问令牌 ——
  const saveRepo = useMutation({
    mutationFn: () => githubTokensApi.saveRepoToken(repoInput.trim()),
    onSuccess: () => {
      toast({ title: '仓库访问令牌已保存' })
      setRepoInput('')
      setRepoEditing(false)
      invalidateTokens()
    },
    onError: (e: unknown) =>
      toast({ title: '保存失败', description: getErrorMessage(e), variant: 'destructive' }),
  })

  const removeRepo = useMutation({
    mutationFn: () => githubTokensApi.removeRepoToken(),
    onSuccess: () => {
      toast({ title: '库内仓库访问令牌已删除' })
      setRepoEditing(false)
      invalidateTokens()
    },
    onError: (e: unknown) =>
      toast({ title: '删除失败', description: getErrorMessage(e), variant: 'destructive' }),
  })

  const submitRepo = () => {
    if (!repoInput.trim() || repoSourceIsEnv) return
    saveRepo.mutate()
  }

  const repoStatusBadge = () => {
    if (!repo?.configured) return <Tag>未配置</Tag>
    if (repo.source && repoTokenSourceText[repo.source]) {
      return <Tag className="border-transparent bg-emerald-600 text-white">{repoTokenSourceText[repo.source]}</Tag>
    }
    return <Tag>已配置</Tag>
  }

  return (
    <div className="space-y-4">
      {/* 卡一：仓库访问令牌（单条、权限较大、不轮换） */}
      <Card
        title={cardTitle(
          '仓库访问令牌',
          '你自己的 GitHub 账号令牌（权限较大、单条不轮换）：模板仓 / 指纹仓同步、内核漏洞同步与高危待捕、工具自更新共用。优先级：ZRE_GITHUB_TOKEN → ~/.config/4zrecon/github.env 的 GH_TOKEN → 此处保存值。',
        )}
      >
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            {repoStatusBadge()}
            {repo?.configured && (
              <span className="font-mono text-sm">{repo.masked}</span>
            )}
            {repo?.configured && !repoEditing && (
              <>
                <Button size="small" onClick={() => setRepoEditing(true)}>
                  更换
                </Button>
                <Popconfirm title="删除令牌？" onConfirm={() => removeRepo.mutate()}>
                  <Button size="small" danger disabled={removeRepo.isPending}>
                    <Trash2 className="h-4 w-4" />
                  </Button>
                </Popconfirm>
              </>
            )}
          </div>

          {(!repo?.configured || repoEditing) && (
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <Input.Password
                  className={repoSourceIsEnv ? 'min-w-72 flex-1 opacity-60' : 'min-w-72 flex-1'}
                  placeholder="ghp_ / github_pat_ …"
                  value={repoInput}
                  disabled={repoSourceIsEnv}
                  onChange={(e) => setRepoInput(e.target.value)}
                  onPressEnter={submitRepo}
                />
                <Button
                  type="primary"
                  disabled={!repoInput.trim() || repoSourceIsEnv}
                  loading={saveRepo.isPending}
                  onClick={submitRepo}
                >
                  保存
                </Button>
                {repoEditing && (
                  <Button
                    onClick={() => {
                      setRepoEditing(false)
                      setRepoInput('')
                    }}
                  >
                    取消
                  </Button>
                )}
              </div>
              {repoSourceIsEnv && (
                <p className="text-xs text-muted-foreground">环境变量优先，此处保存值暂不生效</p>
              )}
            </div>
          )}

          {repoQuery.isError && (
            <div className="text-sm text-destructive">
              读取失败：{getErrorMessage(repoQuery.error)}
            </div>
          )}
        </div>
      </Card>

      {/* 卡二：检索 Token 池（多条轮换、按剩余配额取号） */}
      <Card
        title={cardTitle(
          '检索 Token 池',
          '平台统一检索池：泄露监控、dork 检索、情报 PoC 富化、仓库种子展开与哨兵采集认证共用；多条按剩余配额轮换，入池后自动采集剩余配额。',
        )}
      >
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <Input
              className="w-56"
              placeholder="名称（可空，默认脱敏串）"
              value={name}
              onChange={(e) => setName(e.target.value)}
              onPressEnter={submit}
            />
            <Input.Password
              className="min-w-72 flex-1"
              placeholder="ghp_ / github_pat_ …"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              onPressEnter={submit}
            />
            <Button
              type="primary"
              icon={<Plus className="h-4 w-4" />}
              disabled={!token.trim()}
              loading={add.isPending}
              onClick={submit}
            >
              添加
            </Button>
            <Button
              icon={<RefreshCw className="h-4 w-4" />}
              loading={refreshAll.isPending}
              onClick={() => refreshAll.mutate()}
            >
              刷新配额
            </Button>
          </div>

          <div className="rounded-md border">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b text-left text-xs text-muted-foreground">
                  <th className="p-2">名称</th>
                  <th className="p-2">Token</th>
                  <th className="p-2">状态</th>
                  <th className="p-2">剩余配额</th>
                  <th className="p-2">添加时间</th>
                  <th className="p-2 text-right">操作</th>
                </tr>
              </thead>
              <tbody>
                {items.map((t) => (
                  <tr key={t.id} className="border-b last:border-0">
                    <td className="p-2 font-medium">{t.label || '—'}</td>
                    <td className="p-2 font-mono text-xs">{t.masked}</td>
                    <td className="p-2">
                      {/* 停用后该号不参与检索池轮换，额度数据保留 */}
                      <span title="停用后不参与轮换">
                        <Switch
                          size="small"
                          checked={t.enabled}
                          loading={setEnabled.isPending}
                          onChange={(v) => setEnabled.mutate({ id: t.id, enabled: v })}
                        />
                      </span>
                    </td>
                    <td className="p-2 text-muted-foreground">{quotaText(t)}</td>
                    <td className="p-2 text-muted-foreground">
                      {t.created_at ? formatDate(t.created_at) : '—'}
                    </td>
                    <td className="p-2 text-right">
                      <Popconfirm
                        title={`删除 Token「${t.label || t.masked}」？`}
                        onConfirm={() => remove.mutate(t.id)}
                      >
                        <Button type="text" size="small" danger disabled={remove.isPending}>
                          <Trash2 className="h-4 w-4" />
                        </Button>
                      </Popconfirm>
                    </td>
                  </tr>
                ))}
                {items.length === 0 && (
                  <tr>
                    <td colSpan={6} className="p-6 text-center text-sm text-muted-foreground">
                      <span className="inline-flex items-center gap-1">
                        <KeyRound className="h-4 w-4" />
                        还没有 Token
                      </span>
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          {tokensQuery.isError && (
            <div className="text-sm text-destructive">
              读取失败：{getErrorMessage(tokensQuery.error)}
            </div>
          )}
        </div>
      </Card>
    </div>
  )
}

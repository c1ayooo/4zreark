import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button, Input } from 'antd'
import { publishApi, type PublishConfig } from '@/api/publish'
import Tag from '@/components/intel/Tag'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'

// 发布配置表单（2026-12-30 自情报模块设置弹窗抽出，模板工坊「发布配置」页使用）：
// 发布令牌独立于 GitHub 监控令牌池（监控只读、发布要有 repo 写权限），
// secretbox 加密落库，界面只显示掩码、永不回显。指纹 / PoC / 词表三个发布共用
// 此令牌、仓址与「载体发布到模板仓」开关。

const SOURCE_LABEL: Record<string, string> = {
  settings: '库内配置',
  env: '环境变量',
  fallback: '回退监控令牌',
}

export default function PublishConfigForm() {
  const { toast } = useToast()
  const queryClient = useQueryClient()

  const [pubDraft, setPubDraft] = useState<{ repo: string; ref: string; token: string }>({
    repo: '',
    ref: '',
    token: '',
  })
  const pubQuery = useQuery({ queryKey: ['publish-config'], queryFn: () => publishApi.config() })
  const pub: PublishConfig | undefined = pubQuery.data?.data
  useEffect(() => {
    if (!pub) return
    setPubDraft({ repo: pub.repo, ref: pub.ref, token: '' })
  }, [pub])

  // 自动读取 GitHub 登录名：repo 为空或仍为默认值时，用 gh login 带出 owner
  const ghUserQuery = useQuery({
    queryKey: ['publish-gh-user'],
    queryFn: () => publishApi.ghUser(),
    retry: false,
  })
  const ghLogin = ghUserQuery.data?.data?.login ?? ''
  useEffect(() => {
    if (!ghLogin) return
    setPubDraft((prev) => {
      if (prev.repo) return prev // 用户已手动填写
      return { ...prev, repo: `${ghLogin}/4zrecon-template` }
    })
  }, [ghLogin])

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

  if (pubQuery.isPending) {
    return <p className="py-6 text-center text-sm text-muted-foreground">正在读取发布配置…</p>
  }
  if (pubQuery.isError || !pub) {
    return (
      <div className="rounded-md border bg-muted/20 p-4 text-sm text-muted-foreground">
        发布配置读取失败：{getErrorMessage(pubQuery.error, '未知错误')}
        <Button size="small" className="ml-3" onClick={() => pubQuery.refetch()}>
          重试
        </Button>
      </div>
    )
  }

  return (
    <div className="rounded-md border bg-muted/20 p-4">
      <p className="text-xs leading-5 text-muted-foreground">
        发布令牌独立于 GitHub 监控令牌池（发布需要 repo 写权限）。指纹反哺、PoC 载体、学得词表三个发布共用此令牌、
        仓址与「载体发布到模板仓」开关。
      </p>
      <div className="space-y-2.5 pt-3">
        <div className="flex items-center justify-between gap-4">
          <span className="shrink-0 text-[13px] font-medium">发布令牌</span>
          <div className="flex min-w-0 items-center gap-2">
            {pub.token_set ? (
              <>
                <span className="font-mono text-xs text-muted-foreground">{pub.token_masked}</span>
                <Tag tone="core">{SOURCE_LABEL[pub.token_source] ?? pub.token_source}</Tag>
              </>
            ) : (
              <span className="text-xs text-muted-foreground">未配置（回退监控令牌）</span>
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
            <label className="text-xs text-muted-foreground">发布仓（owner/name）</label>
            <Input
              size="small"
              value={pubDraft.repo}
              placeholder={pub.repo_default}
              onChange={(e) => setPubDraft((p) => ({ ...p, repo: e.target.value }))}
              aria-label="发布仓"
            />
          </div>
          <div className="space-y-1">
            <label className="text-xs text-muted-foreground">分支</label>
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
    </div>
  )
}

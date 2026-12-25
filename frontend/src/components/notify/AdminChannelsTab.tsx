import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { notifyApi, type NotifyConfig } from '@/api/notify'
import { Button, Card, Input, Modal, Select, Switch } from 'antd'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'
import { useConfirm } from '@/components/common/confirm-provider'
import { Plus, RefreshCw, Send, Trash2 } from 'lucide-react'
import { channelTypeIcons, channelTypeLabels, minLevelOptions } from './channelMeta'

// 全局通知渠道 Tab（管理员）：自基座 NotifyPage「通知渠道」页签原样迁移（该页面已删除，
// 由 /settings 的「全局通知」页签挂载）。系统级广播渠道 CRUD ＋ 启停 ＋ 测试 ＋ 最低级别门槛，
// 接口调用（/notify/configs* 与 /notify/test）保持不变；个人订阅渠道见 /watch 的推送渠道页签。

export default function AdminChannelsTab() {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const [showAddDialog, setShowAddDialog] = useState(false)

  // 新建渠道表单
  const [newChannel, setNewChannel] = useState({
    name: '',
    type: 'dingtalk' as NotifyConfig['type'],
    mode: 'webhook' as 'webhook' | 'app',
    webhook: '',
    secret: '',
    appId: '',
    appSecret: '',
    receiveIdType: 'open_id',
    receiveId: '',
    telegramToken: '',
    telegramChatId: '',
    minLevel: '' as NotifyConfig['min_level'],
  })

  const resetNewChannel = () =>
    setNewChannel({
      name: '',
      type: 'dingtalk',
      mode: 'webhook',
      webhook: '',
      secret: '',
      appId: '',
      appSecret: '',
      receiveIdType: 'open_id',
      receiveId: '',
      telegramToken: '',
      telegramChatId: '',
      minLevel: '',
    })

  // 获取配置列表
  const { data: configsData, isLoading: configsLoading, refetch: refetchConfigs } = useQuery({
    queryKey: ['notify-configs'],
    queryFn: notifyApi.getConfigs,
  })

  // 创建配置
  const createMutation = useMutation({
    mutationFn: notifyApi.addConfig,
    onSuccess: () => {
      toast({ title: '创建成功' })
      queryClient.invalidateQueries({ queryKey: ['notify-configs'] })
      setShowAddDialog(false)
      resetNewChannel()
    },
    onError: (e: any) => {
      toast({ title: '创建失败', description: e?.message, variant: 'destructive' })
    },
  })

  // 删除配置
  const deleteMutation = useMutation({
    mutationFn: ({ name, type }: { name: string; type: string }) =>
      notifyApi.deleteConfig(name, type),
    onSuccess: () => {
      toast({ title: '删除成功' })
      queryClient.invalidateQueries({ queryKey: ['notify-configs'] })
    },
    onError: (e) => {
      toast({ title: getErrorMessage(e, '删除失败'), variant: 'destructive' })
    },
  })

  // 改渠道最低接收级别：整份配置回传，后端合并脱敏密钥后覆盖保存
  const minLevelMutation = useMutation({
    mutationFn: ({ config, minLevel }: { config: NotifyConfig; minLevel: NotifyConfig['min_level'] }) =>
      notifyApi.updateConfig({ ...config, min_level: minLevel }),
    onSuccess: () => {
      toast({ title: '级别设置已保存' })
      queryClient.invalidateQueries({ queryKey: ['notify-configs'] })
    },
    onError: (e: any) => {
      toast({ title: '保存失败', description: e?.message, variant: 'destructive' })
    },
  })

  // 切换配置状态
  const toggleMutation = useMutation({
    mutationFn: ({ name, type, enabled }: { name: string; type: string; enabled: boolean }) =>
      notifyApi.enableConfig(name, type, enabled),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['notify-configs'] })
    },
    onError: (e) => {
      toast({ title: getErrorMessage(e, '状态切换失败'), variant: 'destructive' })
    },
  })

  // 测试配置
  const testMutation = useMutation({
    mutationFn: notifyApi.testConfig,
    onSuccess: (res) => {
      if (res.code === 0) {
        toast({ title: '测试成功', description: '通知已发送' })
      } else {
        toast({ title: '测试失败', description: res.message, variant: 'destructive' })
      }
    },
    onError: (e: any) => {
      toast({ title: '测试失败', description: e?.message, variant: 'destructive' })
    },
  })

  const configs = configsData?.data || []

  const handleCreate = () => {
    if (!newChannel.name) {
      toast({ title: '请填写渠道名称', variant: 'destructive' })
      return
    }

    const config: NotifyConfig = {
      name: newChannel.name,
      type: newChannel.type,
      enabled: true,
      min_level: newChannel.minLevel || undefined,
    }

    if (newChannel.type === 'telegram') {
      if (!newChannel.telegramToken || !newChannel.telegramChatId) {
        toast({ title: '请填写 Bot Token 和 Chat ID', variant: 'destructive' })
        return
      }
      config.telegram_bot_token = newChannel.telegramToken
      config.telegram_chat_id = newChannel.telegramChatId
      createMutation.mutate(config)
      return
    }

    if (newChannel.type === 'feishu' && newChannel.mode === 'app') {
      if (!newChannel.appId || !newChannel.appSecret || !newChannel.receiveId) {
        toast({ title: '请填写 App ID、App Secret 和接收者 ID', variant: 'destructive' })
        return
      }
      config.feishu_app_id = newChannel.appId
      config.feishu_app_secret = newChannel.appSecret
      config.feishu_receive_id_type = newChannel.receiveIdType
      config.feishu_receive_id = newChannel.receiveId
    } else {
      if (!newChannel.webhook) {
        toast({ title: '请填写 Webhook 地址', variant: 'destructive' })
        return
      }
      switch (newChannel.type) {
        case 'dingtalk':
          config.dingtalk_webhook = newChannel.webhook
          if (newChannel.secret) config.dingtalk_secret = newChannel.secret
          break
        case 'feishu':
          config.feishu_webhook = newChannel.webhook
          if (newChannel.secret) config.feishu_secret = newChannel.secret
          break
        case 'wechat':
          config.wechat_webhook = newChannel.webhook
          break
        case 'webhook':
          config.webhook_url = newChannel.webhook
          config.webhook_method = 'POST'
          break
      }
    }

    createMutation.mutate(config)
  }

  // 获取配置的投递目标（用于展示）
  const getTargetSummary = (config: NotifyConfig): string => {
    switch (config.type) {
      case 'dingtalk':
        return config.dingtalk_webhook || ''
      case 'feishu':
        if (config.feishu_app_id) {
          return `企业应用 · ${config.feishu_receive_id_type || 'chat_id'} · ${config.feishu_receive_id || ''}`
        }
        return config.feishu_webhook || ''
      case 'wechat':
        return config.wechat_webhook || ''
      case 'telegram':
        return config.telegram_chat_id || ''
      case 'webhook':
        return config.webhook_url || ''
      default:
        return ''
    }
  }

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <p className="text-sm text-muted-foreground">
          系统级广播渠道：任务完成、漏洞、资产变更等全球通知从这里外发；个人订阅请到「关注与订阅
          → 推送渠道」。
        </p>
        <div className="flex shrink-0 gap-2">
          <Button size="small" onClick={() => refetchConfigs()}>
            <RefreshCw className="h-4 w-4 mr-2" />
            刷新
          </Button>
          <Button size="small" type="primary" onClick={() => setShowAddDialog(true)}>
            <Plus className="h-4 w-4 mr-2" />
            添加渠道
          </Button>
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
        {configsLoading ? (
          <div className="col-span-full text-center py-8 text-muted-foreground">
            加载中...
          </div>
        ) : configs.length === 0 ? (
          <div className="col-span-full text-center py-8 text-muted-foreground">
            暂无通知渠道，点击"添加渠道"创建
          </div>
        ) : (
          configs.map((config, index) => (
            <Card key={`${config.name}-${config.type}-${index}`}>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  {channelTypeIcons[config.type]}
                  <span className="text-base font-semibold">{config.name}</span>
                </div>
                <Switch
                  checked={config.enabled}
                  onChange={(checked) =>
                    toggleMutation.mutate({
                      name: config.name,
                      type: config.type,
                      enabled: checked,
                    })
                  }
                />
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                {channelTypeLabels[config.type]}
              </p>
              <div
                className="mb-2 mt-3 truncate text-xs text-muted-foreground"
                title={getTargetSummary(config)}
              >
                {getTargetSummary(config) || '未配置投递目标'}
              </div>
              <div className="mb-2 flex items-center gap-2 text-xs text-muted-foreground">
                <span>最低级别</span>
                <Select
                  size="small"
                  className="w-[150px]"
                  value={config.min_level || ''}
                  onChange={(value) =>
                    minLevelMutation.mutate({ config, minLevel: value as NotifyConfig['min_level'] })
                  }
                  disabled={minLevelMutation.isPending}
                  options={minLevelOptions}
                />
              </div>
              <div className="flex items-center justify-end">
                <div className="flex gap-1">
                  <Button
                    type="text"
                    size="small"
                    onClick={() => testMutation.mutate(config)}
                    disabled={testMutation.isPending}
                    aria-label="测试"
                    icon={<Send className="h-4 w-4" />}
                  />
                  <Button
                    type="text"
                    size="small"
                    danger
                    onClick={async () => {
                      const ok = await confirm({
                        title: `删除通知渠道「${config.name}」？`,
                        destructive: true,
                      })
                      if (ok) deleteMutation.mutate({ name: config.name, type: config.type })
                    }}
                    aria-label="删除"
                    icon={<Trash2 className="h-4 w-4" />}
                  />
                </div>
              </div>
            </Card>
          ))
        )}
      </div>

      {/* 添加渠道对话框 */}
      <Modal
        open={showAddDialog}
        title="添加通知渠道"
        onCancel={() => {
          setShowAddDialog(false)
          resetNewChannel()
        }}
        footer={
          <div className="flex justify-end gap-2">
            <Button
              onClick={() => {
                setShowAddDialog(false)
                resetNewChannel()
              }}
            >
              取消
            </Button>
            <Button type="primary" onClick={handleCreate} loading={createMutation.isPending}>
              创建
            </Button>
          </div>
        }
      >
        <div className="space-y-4 py-2">
          <div className="space-y-2">
            <label className="text-sm font-medium">渠道名称</label>
            <Input
              placeholder="输入渠道名称"
              value={newChannel.name}
              onChange={(e) => setNewChannel({ ...newChannel, name: e.target.value })}
            />
          </div>
          <div className="space-y-2">
            <label className="text-sm font-medium">渠道类型</label>
            <Select
              className="w-full"
              value={newChannel.type}
              onChange={(value) =>
                setNewChannel({ ...newChannel, type: value as NotifyConfig['type'] })
              }
              options={[
                { value: 'dingtalk', label: '钉钉' },
                { value: 'feishu', label: '飞书' },
                { value: 'wechat', label: '企业微信' },
                { value: 'telegram', label: 'Telegram' },
                { value: 'webhook', label: 'WebHook' },
              ]}
            />
          </div>
          <div className="space-y-2">
            <label className="text-sm font-medium">最低接收级别</label>
            <Select
              className="w-full"
              value={newChannel.minLevel || ''}
              onChange={(value) =>
                setNewChannel({ ...newChannel, minLevel: value as NotifyConfig['min_level'] })
              }
              options={minLevelOptions}
            />
            <p className="text-xs text-muted-foreground">
              级别低于门槛的消息不会发到这个渠道，避免普通通知刷屏重要群。
            </p>
          </div>
          {newChannel.type === 'feishu' && (
            <div className="space-y-2">
              <label className="text-sm font-medium">飞书接入方式</label>
              <Select
                className="w-full"
                value={newChannel.mode}
                onChange={(value) =>
                  setNewChannel({ ...newChannel, mode: value as 'webhook' | 'app' })
                }
                options={[
                  { value: 'webhook', label: '群机器人 Webhook' },
                  { value: 'app', label: '企业应用机器人' },
                ]}
              />
            </div>
          )}

          {newChannel.type === 'telegram' ? (
            <>
              <div className="space-y-2">
                <label className="text-sm font-medium">Bot Token</label>
                <Input
                  type="password"
                  placeholder="BotFather 签发的 token"
                  value={newChannel.telegramToken}
                  onChange={(e) =>
                    setNewChannel({ ...newChannel, telegramToken: e.target.value })
                  }
                />
              </div>
              <div className="space-y-2">
                <label className="text-sm font-medium">Chat ID</label>
                <Input
                  placeholder="群 chat_id 或个人 user id"
                  value={newChannel.telegramChatId}
                  onChange={(e) =>
                    setNewChannel({ ...newChannel, telegramChatId: e.target.value })
                  }
                />
              </div>
            </>
          ) : newChannel.type === 'feishu' && newChannel.mode === 'app' ? (
            <>
              <div className="space-y-2">
                <label className="text-sm font-medium">App ID</label>
                <Input
                  placeholder="cli_xxxxxxxxxxxxxxxx"
                  value={newChannel.appId}
                  onChange={(e) => setNewChannel({ ...newChannel, appId: e.target.value })}
                />
              </div>
              <div className="space-y-2">
                <label className="text-sm font-medium">App Secret</label>
                <Input
                  type="password"
                  placeholder="企业应用 App Secret"
                  value={newChannel.appSecret}
                  onChange={(e) => setNewChannel({ ...newChannel, appSecret: e.target.value })}
                />
              </div>
              <div className="space-y-2">
                <label className="text-sm font-medium">接收者类型</label>
                <Select
                  className="w-full"
                  value={newChannel.receiveIdType}
                  onChange={(value) =>
                    setNewChannel({ ...newChannel, receiveIdType: value })
                  }
                  options={[
                    { value: 'open_id', label: 'open_id（个人）' },
                    { value: 'chat_id', label: 'chat_id（群）' },
                    { value: 'user_id', label: 'user_id' },
                    { value: 'union_id', label: 'union_id' },
                    { value: 'email', label: 'email' },
                  ]}
                />
              </div>
              <div className="space-y-2">
                <label className="text-sm font-medium">接收者 ID</label>
                <Input
                  placeholder="ou_xxx / oc_xxx / 邮箱"
                  value={newChannel.receiveId}
                  onChange={(e) => setNewChannel({ ...newChannel, receiveId: e.target.value })}
                />
                <p className="text-xs text-muted-foreground">
                  企业应用需要把机器人加入目标群，或使用 open_id/邮箱发给个人。
                </p>
              </div>
            </>
          ) : (
            <>
              <div className="space-y-2">
                <label className="text-sm font-medium">Webhook 地址</label>
                <Input
                  placeholder="输入 Webhook URL"
                  value={newChannel.webhook}
                  onChange={(e) => setNewChannel({ ...newChannel, webhook: e.target.value })}
                />
              </div>
              {(newChannel.type === 'dingtalk' || newChannel.type === 'feishu') && (
                <div className="space-y-2">
                  <label className="text-sm font-medium">签名密钥 (可选)</label>
                  <Input
                    placeholder="输入签名密钥"
                    value={newChannel.secret}
                    onChange={(e) => setNewChannel({ ...newChannel, secret: e.target.value })}
                  />
                </div>
              )}
            </>
          )}
        </div>
      </Modal>
    </div>
  )
}

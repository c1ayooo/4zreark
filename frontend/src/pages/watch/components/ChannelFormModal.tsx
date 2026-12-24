import { useEffect, useState } from 'react'
import { Button, Input, Modal, Select } from 'antd'
import type { NotifyConfig } from '@/api/notify'
import type { WatchChannelRow } from '@/api/watch'

// 新增 / 编辑 / 测试推送渠道的表单弹窗（§6.4.3）。
// 安全规则（UI-DESIGN §9.5 / AGENTS §2.6）：Webhook 地址与密钥不回显；已保存渠道
// 编辑时需重填连接参数（列表接口不返回地址字段）；签名密钥与 SMTP 密码以掩码
// 「****」回传时后端会保留原值。

export interface ChannelFormValues {
  name: string
  type: NotifyConfig['type']
  minLevel: NonNullable<NotifyConfig['min_level']> | ''
  mode: 'webhook' | 'app'
  webhook: string
  secret: string
  appId: string
  appSecret: string
  receiveIdType: string
  receiveId: string
  telegramToken: string
  telegramChatId: string
  smtpHost: string
  smtpPort: string
  smtpUser: string
  smtpPassword: string
  smtpFrom: string
  emailTo: string
  webhookMethod: string
  webhookHeaders: string
}

const EMPTY: ChannelFormValues = {
  name: '',
  type: 'dingtalk',
  minLevel: '',
  mode: 'webhook',
  webhook: '',
  secret: '',
  appId: '',
  appSecret: '',
  receiveIdType: 'chat_id',
  receiveId: '',
  telegramToken: '',
  telegramChatId: '',
  smtpHost: '',
  smtpPort: '465',
  smtpUser: '',
  smtpPassword: '',
  smtpFrom: '',
  emailTo: '',
  webhookMethod: 'POST',
  webhookHeaders: '',
}

const TYPE_OPTIONS = [
  { value: 'dingtalk', label: '钉钉' },
  { value: 'feishu', label: '飞书' },
  { value: 'wechat', label: '企业微信' },
  { value: 'telegram', label: 'Telegram' },
  { value: 'email', label: '邮件（SMTP）' },
  { value: 'webhook', label: '自定义 Webhook' },
]

// 渠道最低接收级别门槛（与 NotifyPage / 审计 severity 对齐；warning 为旧版值）
const MIN_LEVEL_OPTIONS = [
  { value: '', label: '全部消息' },
  { value: 'low', label: 'low 及以上' },
  { value: 'medium', label: 'medium 及以上' },
  { value: 'high', label: 'high 及以上' },
  { value: 'critical', label: '仅 critical' },
  { value: 'warning', label: 'warning 及以上（旧，同 high）' },
]

/** 表单值 → NotifyConfig（按类型装字段；请求头按「K: V」逐行解析） */
export function toNotifyConfig(v: ChannelFormValues): NotifyConfig {
  const config: NotifyConfig = {
    name: v.name.trim(),
    type: v.type,
    enabled: true,
    min_level: v.minLevel || undefined,
  }
  switch (v.type) {
    case 'dingtalk':
      config.dingtalk_webhook = v.webhook.trim()
      if (v.secret.trim()) config.dingtalk_secret = v.secret.trim()
      break
    case 'feishu':
      if (v.mode === 'app') {
        config.feishu_app_id = v.appId.trim()
        config.feishu_app_secret = v.appSecret.trim()
        config.feishu_receive_id_type = v.receiveIdType
        config.feishu_receive_id = v.receiveId.trim()
      } else {
        config.feishu_webhook = v.webhook.trim()
        if (v.secret.trim()) config.feishu_secret = v.secret.trim()
      }
      break
    case 'wechat':
      config.wechat_webhook = v.webhook.trim()
      break
    case 'telegram':
      config.telegram_bot_token = v.telegramToken.trim()
      config.telegram_chat_id = v.telegramChatId.trim()
      break
    case 'email':
      config.smtp_host = v.smtpHost.trim()
      config.smtp_port = Number(v.smtpPort) || 465
      if (v.smtpUser.trim()) config.smtp_user = v.smtpUser.trim()
      if (v.smtpPassword.trim()) config.smtp_password = v.smtpPassword.trim()
      if (v.smtpFrom.trim()) config.smtp_from = v.smtpFrom.trim()
      config.email_to = v.emailTo
        .split(/[,，;；\s]+/)
        .map((s) => s.trim())
        .filter(Boolean)
      break
    case 'webhook':
      config.webhook_url = v.webhook.trim()
      config.webhook_method = v.webhookMethod || 'POST'
      if (v.webhookHeaders.trim()) {
        const headers: Record<string, string> = {}
        v.webhookHeaders
          .split('\n')
          .map((line) => line.trim())
          .filter(Boolean)
          .forEach((line) => {
            const i = line.indexOf(':')
            if (i > 0) headers[line.slice(0, i).trim()] = line.slice(i + 1).trim()
          })
        if (Object.keys(headers).length > 0) config.webhook_headers = headers
      }
      break
  }
  return config
}

interface ChannelFormModalProps {
  open: boolean
  /** 'create'＝新增；'edit'＝编辑已存渠道；'test'＝只发测试不保存 */
  mode: 'create' | 'edit' | 'test'
  editing?: WatchChannelRow | null
  saving?: boolean
  testing?: boolean
  onCancel: () => void
  onSave: (config: NotifyConfig) => void
  onTest: (config: NotifyConfig) => void
}

const labelCls = 'text-sm font-medium'

export default function ChannelFormModal({
  open,
  mode,
  editing,
  saving,
  testing,
  onCancel,
  onSave,
  onTest,
}: ChannelFormModalProps) {
  const [v, setV] = useState<ChannelFormValues>(EMPTY)

  useEffect(() => {
    if (!open) return
    if (mode === 'create' || !editing) {
      setV(EMPTY)
      return
    }
    // 已存渠道不回显连接参数：只带出名称 / 类型 / 级别（后端列表不含地址字段）
    setV({
      ...EMPTY,
      name: editing.name,
      type: (editing.type as NotifyConfig['type']) || 'dingtalk',
      minLevel: (editing.min_level as ChannelFormValues['minLevel']) ?? '',
    })
  }, [open, mode, editing])

  const patch = (p: Partial<ChannelFormValues>) => setV((prev) => ({ ...prev, ...p }))
  const config = toNotifyConfig(v)

  return (
    <Modal
      open={open}
      title={
        mode === 'edit' ? `编辑渠道「${editing?.name ?? ''}」` : mode === 'test' ? '测试发送' : '新增推送渠道'
      }
      onCancel={onCancel}
      width={560}
      footer={
        <div className="flex justify-end gap-2">
          <Button onClick={onCancel}>取消</Button>
          <Button loading={testing} onClick={() => onTest(config)}>
            测试发送
          </Button>
          {mode !== 'test' && (
            <Button type="primary" className="btn-inverse" loading={saving} onClick={() => onSave(config)}>
              保存
            </Button>
          )}
        </div>
      }
    >
      <div className="space-y-4 py-2">
        {(mode === 'edit' || mode === 'test') && (
          <p className="rounded-ctl border border-warn bg-transparent px-3 py-2 text-xs leading-5 text-warn-text">
            出于安全考虑，已保存的 Webhook 地址与密钥不回显。测试发送 / 保存前请重新粘贴完整地址；
            签名密钥留空则按「清除已存密钥」处理。
          </p>
        )}
        <div className="grid grid-cols-2 gap-3">
          <div className="space-y-1.5">
            <label className={labelCls}>渠道名称</label>
            <Input placeholder="输入渠道名称" value={v.name} onChange={(e) => patch({ name: e.target.value })} />
          </div>
          <div className="space-y-1.5">
            <label className={labelCls}>渠道类型</label>
            <Select
              className="w-full"
              value={v.type}
              onChange={(value) => patch({ type: value })}
              options={TYPE_OPTIONS}
            />
          </div>
        </div>
        <div className="space-y-1.5">
          <label className={labelCls}>最低接收级别</label>
          <Select
            className="w-full"
            value={v.minLevel}
            onChange={(value) => patch({ minLevel: value })}
            options={MIN_LEVEL_OPTIONS}
          />
          <p className="text-xs text-ink-5">级别低于门槛的消息不会发到这个渠道，避免普通通知刷屏重要群。</p>
        </div>

        {v.type === 'telegram' ? (
          <>
            <div className="space-y-1.5">
              <label className={labelCls}>Bot Token</label>
              <Input.Password
                placeholder="BotFather 签发的 token"
                value={v.telegramToken}
                onChange={(e) => patch({ telegramToken: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <label className={labelCls}>Chat ID</label>
              <Input
                placeholder="群 chat_id 或个人 user id"
                value={v.telegramChatId}
                onChange={(e) => patch({ telegramChatId: e.target.value })}
              />
            </div>
          </>
        ) : v.type === 'email' ? (
          <>
            <div className="grid grid-cols-[2fr_1fr] gap-3">
              <div className="space-y-1.5">
                <label className={labelCls}>SMTP 服务器</label>
                <Input placeholder="smtp.example.com" value={v.smtpHost} onChange={(e) => patch({ smtpHost: e.target.value })} />
              </div>
              <div className="space-y-1.5">
                <label className={labelCls}>端口</label>
                <Input placeholder="465" value={v.smtpPort} onChange={(e) => patch({ smtpPort: e.target.value })} />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <label className={labelCls}>用户名（可选）</label>
                <Input value={v.smtpUser} onChange={(e) => patch({ smtpUser: e.target.value })} />
              </div>
              <div className="space-y-1.5">
                <label className={labelCls}>密码（可选）</label>
                <Input.Password value={v.smtpPassword} onChange={(e) => patch({ smtpPassword: e.target.value })} />
              </div>
            </div>
            <div className="space-y-1.5">
              <label className={labelCls}>发件人（可选）</label>
              <Input placeholder="no-reply@example.com" value={v.smtpFrom} onChange={(e) => patch({ smtpFrom: e.target.value })} />
            </div>
            <div className="space-y-1.5">
              <label className={labelCls}>收件人</label>
              <Input
                placeholder="a@example.com, b@example.com"
                value={v.emailTo}
                onChange={(e) => patch({ emailTo: e.target.value })}
              />
            </div>
          </>
        ) : (
          <>
            {v.type === 'feishu' && (
              <div className="space-y-1.5">
                <label className={labelCls}>飞书接入方式</label>
                <Select
                  className="w-full"
                  value={v.mode}
                  onChange={(value) => patch({ mode: value })}
                  options={[
                    { value: 'webhook', label: '群机器人 Webhook' },
                    { value: 'app', label: '企业应用机器人' },
                  ]}
                />
              </div>
            )}
            {v.type === 'feishu' && v.mode === 'app' ? (
              <>
                <div className="grid grid-cols-2 gap-3">
                  <div className="space-y-1.5">
                    <label className={labelCls}>App ID</label>
                    <Input placeholder="cli_xxxxxxxxxxxxxxxx" value={v.appId} onChange={(e) => patch({ appId: e.target.value })} />
                  </div>
                  <div className="space-y-1.5">
                    <label className={labelCls}>App Secret</label>
                    <Input.Password value={v.appSecret} onChange={(e) => patch({ appSecret: e.target.value })} />
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div className="space-y-1.5">
                    <label className={labelCls}>接收者类型</label>
                    <Select
                      className="w-full"
                      value={v.receiveIdType}
                      onChange={(value) => patch({ receiveIdType: value })}
                      options={[
                        { value: 'open_id', label: 'open_id（个人）' },
                        { value: 'chat_id', label: 'chat_id（群）' },
                        { value: 'user_id', label: 'user_id' },
                        { value: 'union_id', label: 'union_id' },
                        { value: 'email', label: 'email' },
                      ]}
                    />
                  </div>
                  <div className="space-y-1.5">
                    <label className={labelCls}>接收者 ID</label>
                    <Input placeholder="ou_xxx / oc_xxx / 邮箱" value={v.receiveId} onChange={(e) => patch({ receiveId: e.target.value })} />
                  </div>
                </div>
              </>
            ) : (
              <>
                <div className="space-y-1.5">
                  <label className={labelCls}>Webhook 地址</label>
                  <Input
                    placeholder="https://...（机器人 Webhook URL）"
                    value={v.webhook}
                    onChange={(e) => patch({ webhook: e.target.value })}
                  />
                </div>
                {(v.type === 'dingtalk' || v.type === 'feishu') && (
                  <div className="space-y-1.5">
                    <label className={labelCls}>签名密钥（可选）</label>
                    <Input.Password
                      placeholder="加签密钥；留空＝清除已存密钥"
                      value={v.secret}
                      onChange={(e) => patch({ secret: e.target.value })}
                    />
                  </div>
                )}
                {v.type === 'webhook' && (
                  <>
                    <div className="grid grid-cols-[1fr_2fr] gap-3">
                      <div className="space-y-1.5">
                        <label className={labelCls}>方法</label>
                        <Select
                          className="w-full"
                          value={v.webhookMethod}
                          onChange={(value) => patch({ webhookMethod: value })}
                          options={['POST', 'PUT', 'GET'].map((m) => ({ value: m, label: m }))}
                        />
                      </div>
                      <div className="space-y-1.5">
                        <label className={labelCls}>请求头（可选，每行「Key: Value」）</label>
                        <Input.TextArea
                          rows={2}
                          placeholder={'Authorization: Bearer xxx'}
                          value={v.webhookHeaders}
                          onChange={(e) => patch({ webhookHeaders: e.target.value })}
                        />
                      </div>
                    </div>
                  </>
                )}
              </>
            )}
          </>
        )}
      </div>
    </Modal>
  )
}

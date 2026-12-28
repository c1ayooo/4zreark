import { Alert, Form, Input, InputNumber, Select } from 'antd'

/**
 * 代理型接入的表单体（UI-DESIGN §6.24）：目标机只跑 rem 服务端、不装 worker，平台侧
 * 起一个带随机凭据的 SOCKS5 出口并写进代理池。只收 SSH 连接与两个端口；隧道密钥、
 * LINK 与出口凭据由平台随机生成并加密落库，界面只显示掩码。
 *
 * 表单实例由父组件持有（弹窗页脚的「开始部署」要触发 submit）。
 */
export interface ProxyDeployFormValues {
  host: string
  port: number
  authMode: 'password' | 'key'
  username: string
  password?: string
  privateKey?: string
  keyPassphrase?: string
  name: string
  relayPort: number
  socksPort?: number
  tags: string
}

export const proxyDeployInitialValues: ProxyDeployFormValues = {
  host: '',
  port: 22,
  authMode: 'password',
  username: 'root',
  name: '',
  relayPort: 18421,
  tags: '',
}

interface Props {
  form: ReturnType<typeof Form.useForm<ProxyDeployFormValues>>[0]
  onSubmit: (values: ProxyDeployFormValues) => void
}

export default function ProxyDeployFields({ form, onSubmit }: Props) {
  // 认证方式切换：密码 / 私钥二选一（与执行型一致）
  const authMode = Form.useWatch('authMode', form) ?? 'password'

  return (
    <Form form={form} initialValues={proxyDeployInitialValues} onFinish={(v) => onSubmit(v)}>
      <Alert
        type="info"
        showIcon
        className="mb-4"
        message="目标机只需 SSH 可达、能被平台访问 relay 端口"
        description="平台上需已安装 rem（工具运行时）并配置 ZRE_SECRET_KEY。接入后目标机的网络位置变成平台的 SOCKS5 出口，自动加入代理池；隧道密钥、链接与出口凭据加密落库，界面只显示掩码。仅支持 Linux 目标机。"
      />
      <div className="grid gap-3 sm:grid-cols-2">
        <div className="grid gap-2">
          <label className="text-sm font-medium">SSH 认证方式</label>
          <Form.Item name="authMode" noStyle>
            <Select
              options={[
                { value: 'password', label: '密码' },
                { value: 'key', label: '私钥' },
              ]}
            />
          </Form.Item>
        </div>
        <div className="grid gap-2">
          <label className="text-sm font-medium" htmlFor="proxy-deploy-host">SSH 主机</label>
          <Form.Item name="host" noStyle rules={[{ required: true, message: '请填写 SSH 主机' }]}>
            <Input id="proxy-deploy-host" placeholder="1.2.3.4 或 node.example.com" />
          </Form.Item>
        </div>
        <div className="grid gap-2">
          <label className="text-sm font-medium" htmlFor="proxy-deploy-port">SSH 端口</label>
          <Form.Item name="port" noStyle>
            <InputNumber id="proxy-deploy-port" className="w-full" min={1} max={65535} />
          </Form.Item>
        </div>
        <div className="grid gap-2">
          <label className="text-sm font-medium" htmlFor="proxy-deploy-user">SSH 用户名</label>
          <Form.Item name="username" noStyle rules={[{ required: true, message: '请填写 SSH 用户名' }]}>
            <Input id="proxy-deploy-user" placeholder="root" />
          </Form.Item>
        </div>
        {authMode === 'password' ? (
          <div className="grid gap-2 sm:col-span-2">
            <label className="text-sm font-medium" htmlFor="proxy-deploy-pass">SSH 密码</label>
            <Form.Item name="password" noStyle>
              <Input id="proxy-deploy-pass" type="password" placeholder="仅本次请求使用" />
            </Form.Item>
          </div>
        ) : (
          <>
            <div className="grid gap-2 sm:col-span-2">
              <label className="text-sm font-medium" htmlFor="proxy-deploy-key">SSH 私钥</label>
              <Form.Item name="privateKey" noStyle>
                <Input.TextArea
                  id="proxy-deploy-key"
                  className="min-h-[110px] font-mono text-xs"
                  placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                />
              </Form.Item>
            </div>
            <div className="grid gap-2 sm:col-span-2">
              <label className="text-sm font-medium" htmlFor="proxy-deploy-key-pass">私钥口令（可选）</label>
              <Form.Item name="keyPassphrase" noStyle>
                <Input id="proxy-deploy-key-pass" type="password" />
              </Form.Item>
            </div>
          </>
        )}
        <div className="grid gap-2">
          <label className="text-sm font-medium" htmlFor="proxy-deploy-name">节点名称</label>
          <Form.Item name="name" noStyle>
            <Input id="proxy-deploy-name" placeholder="留空则使用 SSH 主机名" />
          </Form.Item>
        </div>
        <div className="grid gap-2">
          <label className="text-sm font-medium" htmlFor="proxy-relay-port">relay 端口（目标机公网）</label>
          <Form.Item name="relayPort" noStyle>
            <InputNumber id="proxy-relay-port" className="w-full" min={1} max={65535} />
          </Form.Item>
        </div>
        <div className="grid gap-2">
          <label className="text-sm font-medium" htmlFor="proxy-socks-port">本机 SOCKS 端口（留空自动分配）</label>
          <Form.Item name="socksPort" noStyle>
            <InputNumber id="proxy-socks-port" className="w-full" min={1} max={65535} placeholder="自动" />
          </Form.Item>
        </div>
        <div className="grid gap-2 sm:col-span-2">
          <label className="text-sm font-medium" htmlFor="proxy-deploy-tags">标签</label>
          <Form.Item name="tags" noStyle>
            <Input id="proxy-deploy-tags" placeholder="overseas, high-performance" />
          </Form.Item>
        </div>
      </div>
      <p className="text-xs text-muted-foreground mt-3">
        目标机没有 rem 时平台自动上传（约 3MB，由工具运行时管理）；relay 端口需允许平台访问。本机出口只绑
        127.0.0.1 并带随机凭据，端口扫描经 SOCKS 只能 connect 探测；目标机 rem 服务端重启后需重新接入。
      </p>
    </Form>
  )
}

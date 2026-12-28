import { Modal } from 'antd'
import TaskCreateForm from '@/components/tasks/TaskCreateForm'

interface TaskCreateDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
}

// 创建任务对话框：薄 Modal 外壳，表单体在共享的 TaskCreateForm（与创建页面同一份实现）
export default function TaskCreateDialog({ open, onOpenChange }: TaskCreateDialogProps) {
  return (
    <Modal
      open={open}
      onCancel={() => onOpenChange(false)}
      width={576}
      title={<span className="text-base font-semibold">创建扫描任务</span>}
      footer={null}
      // 表单比一屏高（约 1250px）：弹窗主体限高、内部滚动，标题留在视口里；
      // 表单的底部操作区在对话框里吸底（TaskCreateForm），主按钮不用滚到最后才看得见。
      styles={{ body: { maxHeight: 'calc(100vh - 200px)', overflowY: 'auto' } }}
    >
      <TaskCreateForm
        variant="dialog"
        queriesEnabled={open}
        onCancel={() => onOpenChange(false)}
        onCreated={() => onOpenChange(false)}
      />
    </Modal>
  )
}

// 统一的后端错误信息提取。
// api 拦截器把业务错误(HTTP 200 + code≠0)转成 reject(body 含 message),
// HTTP 层错误 reject error.response.data——两处都取 message,取不到用 fallback。
export function getErrorMessage(e: unknown, fallback = '操作失败'): string {
  const err = e as { message?: string; response?: { data?: { message?: string } } } | null
  if (!err) return fallback
  return (
    (typeof err.message === 'string' && err.message) ||
    (typeof err.response?.data?.message === 'string' && err.response.data.message) ||
    fallback
  )
}

// 并发状态冲突（utils.Conflict → 真实 HTTP 409 + code 409 的统一包）：更新在途、
// 备份/恢复进行中等。拦截器把非 2xx reject 成 error.response.data（{code,message}），
// 业务错误里没有 409 这个 code，所以 code===409 唯一对应冲突。调用方拿到 true 时
// 应展示「已有任务在执行」类文案并刷新在途状态，而不是当普通失败重试。
export function isConflictError(e: unknown): boolean {
  const err = e as { code?: unknown; response?: { status?: unknown } } | null
  return (
    err?.code === 409 || err?.response?.status === 409
  )
}

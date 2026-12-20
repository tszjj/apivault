import { reactive } from 'vue'

// 轻量全局提示（toast）。提示内容只来自服务端 error.message 或前端固定文案，均通过模板插值转义渲染。
let seq = 0
export const toasts = reactive([])

export function dismissToast(id) {
  const idx = toasts.findIndex((t) => t.id === id)
  if (idx >= 0) toasts.splice(idx, 1)
}

export function pushToast(message, type = 'info', duration) {
  const id = ++seq
  const ms = duration ?? (type === 'error' ? 6000 : 3500)
  toasts.push({ id, message: String(message ?? ''), type })
  if (toasts.length > 5) toasts.splice(0, toasts.length - 5)
  if (ms > 0) setTimeout(() => dismissToast(id), ms)
  return id
}

export function toastSuccess(message) {
  return pushToast(message, 'success')
}

export function toastError(message) {
  return pushToast(message, 'error')
}

export function toastInfo(message) {
  return pushToast(message, 'info')
}

// 统一错误提示：401 由 api 层跳转登录页，不再重复弹提示。
export function notifyError(err, fallback = '操作失败，请稍后重试') {
  if (err && err.status === 401) return
  const msg = err && err.message ? err.message : fallback
  toastError(msg)
}

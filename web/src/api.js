import { toastSuccess, toastError } from './toast.js'
import { clearAuth } from './auth.js'

// 统一 API 封装。
// 约定：同源 Cookie 会话；所有请求带 Content-Type 与 X-Requested-With（后端 CSRF 校验要求非 GET 请求必须携带）；
// 非 2xx 解析 {error:{code,message}} 并抛出可读错误；401 清空登录态并跳转登录页（auth 接口除外）。

const AUTH_EXEMPT = new Set([
  '/api/v1/auth/login',
  '/api/v1/auth/setup',
  '/api/v1/auth/status',
  '/api/v1/auth/me',
])

export class ApiError extends Error {
  constructor(message, code = 'UNKNOWN', status = 0) {
    super(message)
    this.name = 'ApiError'
    this.code = code
    this.status = status
  }
}

let unauthorizedHandler = null

// 由 main.js 注册：收到非 auth 接口的 401 时跳转 /login。
export function onUnauthorized(fn) {
  unauthorizedHandler = fn
}

function buildQuery(query) {
  if (!query) return ''
  const usp = new URLSearchParams()
  for (const [k, v] of Object.entries(query)) {
    if (v === undefined || v === null) continue
    const s = String(v)
    if (s === '') continue
    usp.set(k, s)
  }
  return usp.toString()
}

export async function request(method, path, options = {}) {
  const { body, query, raw = false } = options
  const methodUpper = String(method || 'GET').toUpperCase()
  let url = path
  const qs = buildQuery(query)
  if (qs) url += (url.includes('?') ? '&' : '?') + qs

  const init = {
    method: methodUpper,
    credentials: 'same-origin',
    cache: 'no-store',
    headers: {
      'Content-Type': 'application/json',
      'X-Requested-With': 'XMLHttpRequest',
    },
  }
  if (body !== undefined && methodUpper !== 'GET' && methodUpper !== 'HEAD') {
    init.body = JSON.stringify(body)
  }

  let res
  try {
    res = await fetch(url, init)
  } catch {
    throw new ApiError('网络请求失败，请检查服务是否可访问后重试', 'NETWORK_ERROR', 0)
  }

  let text = ''
  try {
    text = await res.text()
  } catch {
    text = ''
  }

  if (!res.ok) {
    let code = `HTTP_${res.status}`
    let message = `请求失败（HTTP ${res.status}）`
    if (text) {
      try {
        const data = JSON.parse(text)
        if (data && data.error && typeof data.error === 'object') {
          if (typeof data.error.code === 'string' && data.error.code) code = data.error.code
          if (typeof data.error.message === 'string' && data.error.message) message = data.error.message
        }
      } catch {
        // 错误体不是 JSON，使用默认文案
      }
    }
    if (res.status === 401) {
      clearAuth()
      if (!AUTH_EXEMPT.has(path) && typeof unauthorizedHandler === 'function') {
        try {
          unauthorizedHandler()
        } catch {
          // 忽略跳转异常
        }
      }
    }
    throw new ApiError(message, code, res.status)
  }

  if (raw) return text
  if (!text) return null
  try {
    return JSON.parse(text)
  } catch {
    throw new ApiError('服务端返回了无法解析的数据', 'BAD_RESPONSE', res.status)
  }
}

const enc = encodeURIComponent

export const api = {
  // ---- 认证 ----
  authStatus: () => request('GET', '/api/v1/auth/status'),
  setup: (setupToken, password) =>
    request('POST', '/api/v1/auth/setup', { body: { setup_token: setupToken, password } }),
  login: (password) => request('POST', '/api/v1/auth/login', { body: { password } }),
  logout: () => request('POST', '/api/v1/auth/logout'),
  me: () => request('GET', '/api/v1/auth/me'),
  changePassword: (oldPassword, newPassword) =>
    request('PUT', '/api/v1/auth/password', { body: { old_password: oldPassword, new_password: newPassword } }),

  // ---- 资产 ----
  listServices: ({ q = '', tag = '', page = 1, pageSize = 20 } = {}) =>
    request('GET', '/api/v1/services', {
      query: { q, tag, page, page_size: pageSize },
    }),
  createService: (input) => request('POST', '/api/v1/services', { body: input }),
  getService: (id) => request('GET', `/api/v1/services/${enc(id)}`),
  updateService: (id, input) => request('PUT', `/api/v1/services/${enc(id)}`, { body: input }),
  deleteService: (id) => request('DELETE', `/api/v1/services/${enc(id)}`),

  // ---- 端点 ----
  createEndpoint: (serviceId, input) =>
    request('POST', `/api/v1/services/${enc(serviceId)}/endpoints`, { body: input }),
  updateEndpoint: (id, input) => request('PUT', `/api/v1/endpoints/${enc(id)}`, { body: input }),
  deleteEndpoint: (id) => request('DELETE', `/api/v1/endpoints/${enc(id)}`),

  // ---- 凭据 ----
  createCredential: (serviceId, input) =>
    request('POST', `/api/v1/services/${enc(serviceId)}/credentials`, { body: input }),
  updateCredential: (id, input) => request('PUT', `/api/v1/credentials/${enc(id)}`, { body: input }),
  deleteCredential: (id) => request('DELETE', `/api/v1/credentials/${enc(id)}`),
  revealCredential: (id) => request('POST', `/api/v1/credentials/${enc(id)}/reveal`),

  // ---- Token ----
  listTokens: () => request('GET', '/api/v1/tokens'),
  createToken: (name) => request('POST', '/api/v1/tokens', { body: { name } }),
  updateToken: (id, patch) => request('PATCH', `/api/v1/tokens/${enc(id)}`, { body: patch }),
  revokeToken: (id) => request('DELETE', `/api/v1/tokens/${enc(id)}`),

  // ---- 审计 ----
  listAudit: (params) => request('GET', '/api/v1/audit', { query: params }),

  // ---- 设置 ----
  getSettings: () => request('GET', '/api/v1/settings'),
  updateSettings: (expiryWarnDays) =>
    request('PUT', '/api/v1/settings', { body: { expiry_warn_days: expiryWarnDays } }),
  exportDataRaw: (includeCredentials) =>
    request('GET', '/api/v1/settings/export', {
      query: { include_credentials: includeCredentials ? 'true' : 'false' },
      raw: true,
    }),
  importData: (data) => request('POST', '/api/v1/settings/import', { body: data }),
}

// 复制文本：优先 navigator.clipboard（需安全上下文），失败则降级为 execCommand('copy')。
export async function copyText(text) {
  const value = String(text ?? '')
  if (!value) return false
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function' && window.isSecureContext) {
      await navigator.clipboard.writeText(value)
      return true
    }
  } catch {
    // 降级到 execCommand
  }
  try {
    const ta = document.createElement('textarea')
    ta.value = value
    ta.setAttribute('readonly', '')
    ta.style.position = 'fixed'
    ta.style.top = '-1000px'
    ta.style.left = '-1000px'
    ta.style.opacity = '0'
    document.body.appendChild(ta)
    ta.focus()
    ta.select()
    let ok = false
    try {
      ok = document.execCommand('copy')
    } catch {
      ok = false
    }
    document.body.removeChild(ta)
    return ok
  } catch {
    return false
  }
}

export async function copyWithToast(text, okMessage = '已复制到剪贴板') {
  const ok = await copyText(text)
  if (ok) toastSuccess(okMessage)
  else toastError('复制失败，请手动选中文本后复制')
  return ok
}

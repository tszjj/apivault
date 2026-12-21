// 前端通用格式化、校验与转换工具。

const pad2 = (n) => String(n).padStart(2, '0')

// 将服务端 UTC RFC3339 文本格式化为本地时间 "YYYY-MM-DD HH:mm:ss"
export function formatTime(iso) {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return String(iso)
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`
}

// 本地时间 "YYYY-MM-DD HH:mm"
export function formatDateTimeShort(iso) {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return String(iso)
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`
}

// RFC3339（UTC）→ <input type="datetime-local"> 的本地时间字符串
export function toLocalInputValue(iso) {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}T${pad2(d.getHours())}:${pad2(d.getMinutes())}`
}

// <input type="datetime-local"> 的本地时间 → UTC RFC3339（精确到秒，去掉毫秒）
export function localInputToRFC3339(value) {
  if (!value) return ''
  const d = new Date(value)
  if (Number.isNaN(d.getTime())) return ''
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z')
}

// 同 localInputToRFC3339，但把结束时间扩展到所选分钟的最后一秒（含该分钟内的全部记录）
export function localInputToRFC3339MinuteEnd(value) {
  if (!value) return ''
  const d = new Date(value)
  if (Number.isNaN(d.getTime())) return ''
  return new Date(d.getTime() + 59 * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z')
}

export function runeLength(s) {
  return Array.from(String(s ?? '')).length
}

export function byteLength(s) {
  return new TextEncoder().encode(String(s ?? '')).length
}

export function formatBytes(n) {
  const v = Number(n) || 0
  if (v < 1024) return `${v} B`
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KiB`
  return `${(v / 1024 / 1024).toFixed(2)} MiB`
}

// 时间戳（本地时间）用于导出文件名：20261220-180000
export function timestampStamp(date = new Date()) {
  return `${date.getFullYear()}${pad2(date.getMonth() + 1)}${pad2(date.getDate())}-${pad2(date.getHours())}${pad2(date.getMinutes())}${pad2(date.getSeconds())}`
}

// 密码策略：长度 ≥ 10（按 Unicode 码点），且同时包含 ASCII 字母与数字。返回空字符串表示通过。
export function passwordProblem(password) {
  const s = String(password ?? '')
  if (runeLength(s) < 10) return '密码长度至少 10 个字符'
  if (!/[A-Za-z]/.test(s) || !/[0-9]/.test(s)) return '密码必须同时包含字母和数字'
  return ''
}

// 仅允许 http(s) 链接用于页面跳转（防 javascript: 等协议注入）
export function safeHttpUrl(raw) {
  const s = String(raw ?? '').trim()
  if (!/^https?:\/\//i.test(s)) return ''
  return s
}

// 标签输入解析：逗号（中英文）或换行分隔，trim、去空、保序去重
export function parseTags(text) {
  const out = []
  const seen = new Set()
  for (const piece of String(text ?? '').split(/[,，\n]+/)) {
    const t = piece.trim()
    if (!t) continue
    if (!seen.has(t)) {
      seen.add(t)
      out.push(t)
    }
  }
  return out
}

// 校验并构造 ServiceInput；返回 { input } 或 { error }
export function buildServiceInput(form) {
  const name = String(form.name ?? '').trim()
  if (!name) return { error: '请填写服务名称' }
  if (runeLength(name) > 100) return { error: '服务名称不能超过 100 个字符' }

  const fields = [
    ['website', '官网地址'],
    ['console_url', '控制台地址'],
    ['docs_url', '文档地址'],
  ]
  const urls = {}
  for (const [key, label] of fields) {
    const v = String(form[key] ?? '').trim()
    if (v) {
      if (!/^https?:\/\//i.test(v)) return { error: `${label}须以 http:// 或 https:// 开头` }
      if (v.length > 2048) return { error: `${label}不能超过 2048 个字符` }
    }
    urls[key] = v
  }

  const notes = String(form.notes ?? '')
  if (runeLength(notes) > 4000) return { error: '备注不能超过 4000 个字符' }

  const tags = parseTags(form.tagsText)
  if (tags.length > 20) return { error: `标签最多 20 个（当前 ${tags.length} 个）` }
  for (const t of tags) {
    if (runeLength(t) > 50) return { error: '单个标签不能超过 50 个字符' }
  }

  return {
    input: {
      name,
      website: urls.website,
      console_url: urls.console_url,
      docs_url: urls.docs_url,
      notes,
      tags,
    },
  }
}

// 登录后跳转目标只允许站内路径，避免开放重定向
export function safeRedirect(target) {
  if (typeof target !== 'string') return '/'
  if (!target.startsWith('/') || target.startsWith('//') || target.startsWith('/login')) return '/'
  return target
}

export function normalizeService(data) {
  const s = data && typeof data === 'object' ? data : {}
  return {
    ...s,
    tags: Array.isArray(s.tags) ? s.tags : [],
    endpoints: Array.isArray(s.endpoints) ? s.endpoints : [],
    credentials: Array.isArray(s.credentials) ? s.credentials : [],
    endpoint_count: Number.isFinite(Number(s.endpoint_count)) ? Number(s.endpoint_count) : (Array.isArray(s.endpoints) ? s.endpoints.length : 0),
    credential_count: Number.isFinite(Number(s.credential_count)) ? Number(s.credential_count) : (Array.isArray(s.credentials) ? s.credentials.length : 0),
  }
}

export const ENDPOINT_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']

export const CREDENTIAL_TYPES = [
  { value: 'key', label: 'SecretId + API Key（key）' },
  { value: 'bearer', label: 'Bearer Token（bearer）' },
  { value: 'basic', label: '用户名 + 密码（basic）' },
]

export function credentialTypeLabel(type) {
  if (type === 'key') return 'API Key'
  if (type === 'bearer') return 'Bearer'
  if (type === 'basic') return 'Basic'
  return String(type || '未知')
}

// 常见审计动作的中文说明
export const ACTION_LABELS = {
  'service.create': '新建服务',
  'service.update': '更新服务',
  'service.delete': '删除服务',
  'endpoint.create': '新增端点',
  'endpoint.update': '更新端点',
  'endpoint.delete': '删除端点',
  'credential.create': '新增凭据',
  'credential.update': '更新凭据',
  'credential.delete': '删除凭据',
  'credential.reveal': '查看凭据明文',
  'token.create': '新建 Token',
  'token.update': '更新 Token',
  'token.revoke': '吊销 Token',
  'settings.update': '更新设置',
  'data.export': '导出数据',
  'data.import': '导入数据',
  'mcp.auth': 'MCP 鉴权',
  'mcp.search_apis': 'MCP 搜索 API',
  'mcp.get_api': 'MCP 获取详情',
  'mcp.add_service': 'MCP 登记服务',
  'mcp.add_endpoint': 'MCP 登记端点',
  'mcp.list_tags': 'MCP 标签列表',
}

export function actionLabel(action) {
  return ACTION_LABELS[action] || ''
}

export function sourceTypeLabel(type) {
  if (type === 'admin') return '管理端'
  if (type === 'mcp') return 'MCP'
  if (type === 'system') return '系统'
  return String(type || '')
}

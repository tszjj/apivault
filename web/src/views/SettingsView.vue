<script setup>
import { ref, reactive, onMounted } from 'vue'
import { api } from '../api.js'
import { toastSuccess, notifyError } from '../toast.js'
import { formatBytes, formatTime, passwordProblem, timestampStamp } from '../utils.js'
import ConfirmDialog from '../components/ConfirmDialog.vue'

const MAX_IMPORT_BYTES = 1024 * 1024 // 服务端请求体上限 1 MiB

// ---------------- 系统信息 ----------------
const settings = ref(null)
const loading = ref(true)
const loadError = ref('')
const warnInput = ref('')

function applySettings(s) {
  const obj = s && typeof s === 'object' ? s : {}
  settings.value = obj
  warnInput.value = obj.expiry_warn_days != null ? String(obj.expiry_warn_days) : ''
}

async function load(silent = false) {
  if (!silent) {
    loading.value = true
    loadError.value = ''
  }
  try {
    const res = await api.getSettings()
    applySettings(res)
  } catch (err) {
    if (err && err.status === 401) return
    if (silent) notifyError(err, '刷新设置失败')
    else {
      settings.value = null
      loadError.value = (err && err.message) || '加载设置失败'
    }
  } finally {
    if (!silent) loading.value = false
  }
}

onMounted(() => load())

// ---------------- 到期提醒天数 ----------------
const warnBusy = ref(false)
const warnError = ref('')

async function saveWarnDays() {
  warnError.value = ''
  if (warnBusy.value) return
  const raw = String(warnInput.value ?? '').trim()
  if (!/^\d+$/.test(raw)) {
    warnError.value = '请输入 1–365 的整数'
    return
  }
  const n = Number(raw)
  if (!Number.isInteger(n) || n < 1 || n > 365) {
    warnError.value = '到期提醒天数须为 1–365 的整数'
    return
  }
  warnBusy.value = true
  try {
    const res = await api.updateSettings(n)
    if (res && typeof res === 'object') applySettings(res)
    else applySettings({ ...(settings.value || {}), expiry_warn_days: n })
    toastSuccess(`到期提醒天数已更新为 ${n} 天`)
  } catch (err) {
    if (err && err.status === 401) return
    warnError.value = (err && err.message) || '保存到期提醒天数失败'
  } finally {
    warnBusy.value = false
  }
}

// ---------------- 修改密码 ----------------
const pwd = reactive({ old: '', new: '', confirm: '' })
const pwdBusy = ref(false)
const pwdError = ref('')

async function submitPassword() {
  pwdError.value = ''
  if (pwdBusy.value) return
  if (!pwd.old) {
    pwdError.value = '请输入原密码'
    return
  }
  const issue = passwordProblem(pwd.new)
  if (issue) {
    pwdError.value = `新密码不符合要求：${issue}`
    return
  }
  if (pwd.new !== pwd.confirm) {
    pwdError.value = '两次输入的新密码不一致'
    return
  }
  if (pwd.new === pwd.old) {
    pwdError.value = '新密码不能与原密码相同'
    return
  }
  pwdBusy.value = true
  try {
    await api.changePassword(pwd.old, pwd.new)
    pwd.old = ''
    pwd.new = ''
    pwd.confirm = ''
    toastSuccess('密码修改成功，除当前会话外的其他会话已失效')
  } catch (err) {
    if (err && err.status === 401) return
    pwd.old = ''
    pwdError.value = (err && err.message) || '修改密码失败'
  } finally {
    pwdBusy.value = false
  }
}

// ---------------- 导出 ----------------
const includeCreds = ref(false)
const exportBusy = ref(false)
const exportError = ref('')

async function doExport() {
  exportError.value = ''
  if (exportBusy.value) return
  exportBusy.value = true
  try {
    const text = await api.exportDataRaw(includeCreds.value)
    let parsed = null
    try {
      parsed = JSON.parse(text)
    } catch {
      throw new Error('导出内容不是合法的 JSON，已取消下载')
    }
    const svcCount = parsed && Array.isArray(parsed.services) ? parsed.services.length : 0
    const filename = `apivault-export-${timestampStamp(new Date())}${includeCreds.value ? '-with-credentials' : ''}.json`
    const blob = new Blob([text], { type: 'application/json;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    a.style.display = 'none'
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    setTimeout(() => URL.revokeObjectURL(url), 1500)
    toastSuccess(`导出完成（${svcCount} 个服务），文件 ${filename} 已开始下载`)
  } catch (err) {
    if (err && err.status === 401) return
    exportError.value = (err && err.message) || '导出失败'
  } finally {
    exportBusy.value = false
  }
}

// ---------------- 导入 ----------------
const fileInput = ref(null)
const importFile = ref(null) // { name, size }
const importData = ref(null) // 本地 JSON.parse 后的对象
const importPreview = ref(null) // { services, endpoints, credentials, exportedAt, appVersion }
const importError = ref('')
const importConfirmOpen = ref(false)
const importBusy = ref(false)
const importResult = ref(null)

function pickFile() {
  if (importBusy.value) return
  const el = fileInput.value
  if (!el) return
  el.value = ''
  el.click()
}

function clearImportSelection() {
  if (importBusy.value) return
  importFile.value = null
  importData.value = null
  importPreview.value = null
  importError.value = ''
}

function validateImportData(data) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    return '导入文件顶层必须是 JSON 对象'
  }
  if (data.schemaVersion !== 1) {
    const actual = typeof data.schemaVersion === 'undefined' ? '缺失' : JSON.stringify(data.schemaVersion)
    return `不支持的 schemaVersion：需要 1，实际为 ${actual}`
  }
  if (!Array.isArray(data.services)) {
    return '导入文件缺少 services 数组'
  }
  for (let i = 0; i < data.services.length; i++) {
    const s = data.services[i]
    if (!s || typeof s !== 'object' || Array.isArray(s)) {
      return `services[${i}] 不是对象`
    }
    if (s.tags !== undefined && !Array.isArray(s.tags)) return `services[${i}].tags 必须是数组`
    if (s.endpoints !== undefined && !Array.isArray(s.endpoints)) return `services[${i}].endpoints 必须是数组`
    if (s.credentials !== undefined && !Array.isArray(s.credentials)) return `services[${i}].credentials 必须是数组`
  }
  return ''
}

async function onFileChange(e) {
  const file = e.target.files && e.target.files[0] ? e.target.files[0] : null
  // 立即清空 input，保证再次选择同一文件也能触发 change
  e.target.value = ''
  importError.value = ''
  importFile.value = null
  importData.value = null
  importPreview.value = null
  importResult.value = null
  if (!file) return
  if (file.size > MAX_IMPORT_BYTES) {
    importError.value = `文件大小 ${formatBytes(file.size)} 超过 1 MiB 上限，服务端将拒绝导入`
    return
  }
  let text = ''
  try {
    text = await file.text()
  } catch {
    importError.value = '读取文件失败，请重试'
    return
  }
  let data
  try {
    data = JSON.parse(text)
  } catch {
    importError.value = '文件内容不是合法的 JSON'
    return
  }
  const problem = validateImportData(data)
  if (problem) {
    importError.value = problem
    return
  }
  let endpoints = 0
  let credentials = 0
  for (const s of data.services) {
    if (Array.isArray(s.endpoints)) endpoints += s.endpoints.length
    if (Array.isArray(s.credentials)) credentials += s.credentials.length
  }
  importFile.value = { name: file.name || '未命名文件', size: file.size }
  importData.value = data
  importPreview.value = {
    services: data.services.length,
    endpoints,
    credentials,
    exportedAt: typeof data.exportedAt === 'string' ? data.exportedAt : '',
    appVersion: typeof data.appVersion === 'string' ? data.appVersion : '',
  }
}

function openImportConfirm() {
  if (!importData.value || !importPreview.value || importBusy.value) return
  importConfirmOpen.value = true
}

function cancelImportConfirm() {
  if (importBusy.value) return
  importConfirmOpen.value = false
}

async function confirmImport() {
  if (!importData.value || importBusy.value) return
  importBusy.value = true
  importError.value = ''
  try {
    const res = await api.importData(importData.value)
    importResult.value = {
      services: Number(res && res.services) || 0,
      endpoints: Number(res && res.endpoints) || 0,
      credentials: Number(res && res.credentials) || 0,
    }
    importConfirmOpen.value = false
    importFile.value = null
    importData.value = null
    importPreview.value = null
    toastSuccess(
      `导入完成：${importResult.value.services} 个服务、${importResult.value.endpoints} 个端点、${importResult.value.credentials} 个凭据`
    )
    await load(true)
  } catch (err) {
    importConfirmOpen.value = false
    if (err && err.status === 401) return
    importError.value = (err && err.message) || '导入失败'
  } finally {
    importBusy.value = false
  }
}
</script>

<template>
  <section class="page">
    <header class="page-head">
      <div>
        <h1 class="page-title">设置</h1>
        <p class="page-desc">系统信息、到期提醒、管理员密码与数据导入导出</p>
      </div>
      <button type="button" class="btn" :disabled="loading" @click="load()">刷新</button>
    </header>

    <div v-if="loadError" class="alert alert-error stack" role="alert">
      <span>{{ loadError }}</span>
      <div><button type="button" class="btn btn-sm" @click="load()">重试</button></div>
    </div>

    <div v-else-if="loading" class="loading-box">
      <span class="spinner" aria-hidden="true"></span>
      <span>正在加载设置…</span>
    </div>

    <div v-else class="settings-stack">
      <!-- 系统信息 -->
      <div class="panel">
        <div class="section-head">
          <h2 class="section-title">系统信息</h2>
        </div>
        <dl v-if="settings" class="kv">
          <div>
            <dt>数据库路径</dt>
            <dd><code class="break-all">{{ settings.db_path || '—' }}</code></dd>
          </div>
          <div>
            <dt>Schema 版本</dt>
            <dd>{{ settings.schema_version ?? '—' }}</dd>
          </div>
          <div>
            <dt>应用版本</dt>
            <dd>{{ settings.app_version || '—' }}</dd>
          </div>
          <div>
            <dt>当前到期提醒天数</dt>
            <dd>{{ settings.expiry_warn_days ?? '—' }} 天</dd>
          </div>
        </dl>
      </div>

      <!-- 到期提醒 -->
      <div class="panel">
        <div class="section-head">
          <h2 class="section-title">到期提醒</h2>
        </div>
        <form class="form" novalidate @submit.prevent="saveWarnDays">
          <div class="field field-inline">
            <label class="field-label" for="st-warn">凭据到期提前提醒天数</label>
            <div class="inline-control">
              <input id="st-warn" v-model="warnInput" class="input input-num" type="number" min="1" max="365" step="1" inputmode="numeric" />
              <span class="muted">天</span>
              <button type="submit" class="btn btn-primary" :disabled="warnBusy">{{ warnBusy ? '保存中…' : '保存' }}</button>
            </div>
            <p class="hint">范围 1–365。凭据到期时间不晚于「当前时间 + 提醒天数」时，会在资产列表与详情中标记「临近到期」。</p>
          </div>
          <div v-if="warnError" class="alert alert-error" role="alert">{{ warnError }}</div>
        </form>
      </div>

      <!-- 修改密码 -->
      <div class="panel">
        <div class="section-head">
          <h2 class="section-title">修改管理员密码</h2>
        </div>
        <form class="form" novalidate autocomplete="off" @submit.prevent="submitPassword">
          <div class="form-grid-3">
            <div class="field">
              <label class="field-label" for="st-old">原密码 <span class="req">*</span></label>
              <input id="st-old" v-model="pwd.old" class="input" type="password" autocomplete="current-password" />
            </div>
            <div class="field">
              <label class="field-label" for="st-new">新密码 <span class="req">*</span></label>
              <input id="st-new" v-model="pwd.new" class="input" type="password" autocomplete="new-password" placeholder="至少 10 位，含字母和数字" />
            </div>
            <div class="field">
              <label class="field-label" for="st-confirm">确认新密码 <span class="req">*</span></label>
              <input id="st-confirm" v-model="pwd.confirm" class="input" type="password" autocomplete="new-password" />
            </div>
          </div>
          <p class="hint">密码长度至少 10 个字符，且必须同时包含字母与数字。修改成功后，除当前会话外的其他登录会话将全部失效。</p>
          <div v-if="pwdError" class="alert alert-error" role="alert">{{ pwdError }}</div>
          <div class="form-actions">
            <button type="submit" class="btn btn-primary" :disabled="pwdBusy">{{ pwdBusy ? '提交中…' : '修改密码' }}</button>
          </div>
        </form>
      </div>

      <!-- 导出 -->
      <div class="panel">
        <div class="section-head">
          <h2 class="section-title">数据导出</h2>
        </div>
        <div class="stack">
          <label class="check-row">
            <input v-model="includeCreds" type="checkbox" />
            <span>
              包含凭据密文（<code>include_credentials=true</code>）
              <span class="muted small">— 未勾选时导出不含凭据；勾选后导出 AES-256-GCM 密文与 nonce（不含明文）</span>
            </span>
          </label>
          <div class="alert alert-info">
            导出内容包括全部服务、标签、端点、凭据与到期提醒天数；<strong>不包含</strong>管理员密码、MCP Token、会话与审计日志。
            勾选凭据密文时，导入到其他实例后需使用<strong>相同主密钥</strong>才能解密，否则凭据显示为不可用。
          </div>
          <div v-if="exportError" class="alert alert-error" role="alert">{{ exportError }}</div>
          <div class="form-actions">
            <button type="button" class="btn btn-primary" :disabled="exportBusy" @click="doExport">
              {{ exportBusy ? '导出中…' : includeCreds ? '导出 JSON（含凭据密文）' : '导出 JSON（不含凭据）' }}
            </button>
          </div>
        </div>
      </div>

      <!-- 导入 -->
      <div class="panel">
        <div class="section-head">
          <h2 class="section-title">数据导入</h2>
        </div>
        <div class="stack">
          <div class="alert alert-warn">
            导入为<strong>全量覆盖</strong>：会先清空当前全部服务、端点、标签、凭据，再写入导入文件内容，并覆盖到期提醒天数。
            管理员密码、MCP Token、会话与审计日志不受影响。此操作不可撤销，建议先导出备份。
          </div>
          <div class="import-pick">
            <input
              ref="fileInput"
              class="sr-only"
              type="file"
              accept=".json,application/json"
              aria-label="选择要导入的 JSON 文件"
              @change="onFileChange"
            />
            <button type="button" class="btn" :disabled="importBusy" @click="pickFile">选择 .json 文件…</button>
            <span v-if="importFile" class="muted small">{{ importFile.name }}（{{ formatBytes(importFile.size) }}）</span>
            <span v-else class="muted small">先在本地解析并校验结构，再二次确认后提交</span>
          </div>

          <div v-if="importError" class="alert alert-error" role="alert">{{ importError }}</div>

          <div v-if="importPreview" class="import-preview">
            <h3 class="import-preview-title">预检结果</h3>
            <dl class="kv kv-compact">
              <div>
                <dt>服务</dt>
                <dd>{{ importPreview.services }} 个</dd>
              </div>
              <div>
                <dt>端点</dt>
                <dd>{{ importPreview.endpoints }} 个</dd>
              </div>
              <div>
                <dt>凭据</dt>
                <dd>
                  {{ importPreview.credentials }} 个
                  <span v-if="importPreview.credentials > 0" class="muted small">（含密文，需相同主密钥才能解密）</span>
                </dd>
              </div>
              <div v-if="importPreview.exportedAt">
                <dt>导出时间</dt>
                <dd>{{ formatTime(importPreview.exportedAt) }}</dd>
              </div>
              <div v-if="importPreview.appVersion">
                <dt>导出版本</dt>
                <dd>{{ importPreview.appVersion }}</dd>
              </div>
            </dl>
            <div class="form-actions">
              <button type="button" class="btn btn-danger" :disabled="importBusy" @click="openImportConfirm">导入并覆盖当前数据…</button>
              <button type="button" class="btn" :disabled="importBusy" @click="clearImportSelection">取消</button>
            </div>
          </div>

          <div v-if="importResult" class="alert alert-success import-result" role="status">
            导入完成：{{ importResult.services }} 个服务、{{ importResult.endpoints }} 个端点、{{ importResult.credentials }} 个凭据。
          </div>
        </div>
      </div>
    </div>

    <!-- 导入二次确认 -->
    <ConfirmDialog
      :open="importConfirmOpen"
      title="确认导入并覆盖"
      confirm-text="确认导入并覆盖"
      danger
      :loading="importBusy"
      @confirm="confirmImport"
      @cancel="cancelImportConfirm"
    >
      <template v-if="importPreview">
        <p>即将导入文件「<strong>{{ importFile ? importFile.name : '' }}</strong>」：</p>
        <p>
          <strong>{{ importPreview.services }}</strong> 个服务、<strong>{{ importPreview.endpoints }}</strong> 个端点、<strong>{{ importPreview.credentials }}</strong> 个凭据。
        </p>
        <p class="confirm-warn">
          当前实例中的全部服务、端点、标签、凭据将被<strong>清空并替换</strong>，到期提醒天数也会被覆盖。此操作不可恢复，且不会导入管理员密码、MCP Token、会话与审计日志。
        </p>
      </template>
    </ConfirmDialog>
  </section>
</template>

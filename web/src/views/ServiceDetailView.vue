<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api, copyWithToast } from '../api.js'
import { toastSuccess, notifyError } from '../toast.js'
import {
  formatTime,
  toLocalInputValue,
  localInputToRFC3339,
  parseTags,
  buildServiceInput,
  runeLength,
  byteLength,
  ENDPOINT_METHODS,
  CREDENTIAL_TYPES,
  credentialTypeLabel,
  normalizeService,
} from '../utils.js'
import Modal from '../components/Modal.vue'
import ConfirmDialog from '../components/ConfirmDialog.vue'

const route = useRoute()
const router = useRouter()

const REVEAL_TTL_MS = 30000

const serviceId = computed(() => String(route.params.id ?? ''))
const service = ref(null)
const loading = ref(true)
const loadError = ref('')
const notFound = ref(false)

// ---------------- 基本信息表单 ----------------
const form = reactive({ name: '', website: '', console_url: '', docs_url: '', notes: '', tagsText: '' })
const formError = ref('')
const saveBusy = ref(false)
const formTags = computed(() => parseTags(form.tagsText))

const formDirty = computed(() => {
  const s = service.value
  if (!s) return false
  return (
    form.name.trim() !== (s.name || '') ||
    form.website.trim() !== (s.website || '') ||
    form.console_url.trim() !== (s.console_url || '') ||
    form.docs_url.trim() !== (s.docs_url || '') ||
    form.notes !== (s.notes || '') ||
    JSON.stringify(parseTags(form.tagsText)) !== JSON.stringify(s.tags || [])
  )
})

function resetForm() {
  const s = service.value
  if (!s) return
  form.name = s.name || ''
  form.website = s.website || ''
  form.console_url = s.console_url || ''
  form.docs_url = s.docs_url || ''
  form.notes = s.notes || ''
  form.tagsText = (s.tags || []).join(', ')
  formError.value = ''
}

async function saveService() {
  formError.value = ''
  if (saveBusy.value || !service.value) return
  const built = buildServiceInput(form)
  if (built.error) {
    formError.value = built.error
    return
  }
  saveBusy.value = true
  try {
    await api.updateService(service.value.id, built.input)
    toastSuccess('服务信息已保存')
    await load(true)
    resetForm()
  } catch (err) {
    if (err && err.status === 401) return
    formError.value = (err && err.message) || '保存失败'
  } finally {
    saveBusy.value = false
  }
}

// ---------------- 加载详情 ----------------
async function load(silent = false) {
  if (!silent) {
    loading.value = true
    loadError.value = ''
    notFound.value = false
  }
  try {
    const data = await api.getService(serviceId.value)
    const wasDirty = formDirty.value
    service.value = normalizeService(data)
    if (!silent || !wasDirty) resetForm()
  } catch (err) {
    if (err && err.status === 401) return
    if (err && err.status === 404) {
      service.value = null
      notFound.value = true
      return
    }
    if (silent) {
      notifyError(err, '刷新服务详情失败')
    } else {
      service.value = null
      loadError.value = (err && err.message) || '加载服务详情失败'
    }
  } finally {
    if (!silent) loading.value = false
  }
}

// ---------------- 凭据明文显示（30 秒自动隐藏） ----------------
const reveal = reactive({}) // credentialId -> { value, value2, expireAt, timer }
const revealing = reactive({}) // credentialId -> bool
const nowTick = ref(Date.now())
let tickTimer = null

function hideReveal(id) {
  const r = reveal[id]
  if (!r) return
  if (r.timer) clearTimeout(r.timer)
  delete reveal[id]
}

function clearAllReveals() {
  for (const id of Object.keys(reveal)) hideReveal(id)
}

function autoHideExpired() {
  const now = nowTick.value
  for (const id of Object.keys(reveal)) {
    if (reveal[id] && reveal[id].expireAt <= now) hideReveal(id)
  }
}

function remainingSeconds(id) {
  const r = reveal[id]
  if (!r) return 0
  return Math.max(0, Math.ceil((r.expireAt - nowTick.value) / 1000))
}

async function toggleReveal(cred) {
  if (reveal[cred.id]) {
    hideReveal(cred.id)
    return
  }
  if (revealing[cred.id]) return
  revealing[cred.id] = true
  try {
    const res = await api.revealCredential(cred.id)
    const value = res && typeof res.value === 'string' ? res.value : ''
    const value2 = res && typeof res.value2 === 'string' ? res.value2 : ''
    const expireAt = Date.now() + REVEAL_TTL_MS
    const timer = setTimeout(() => hideReveal(cred.id), REVEAL_TTL_MS + 50)
    reveal[cred.id] = { value, value2, expireAt, timer }
  } catch (err) {
    notifyError(err, '获取凭据明文失败')
  } finally {
    delete revealing[cred.id]
  }
}

function copyRevealed(cred, which) {
  const r = reveal[cred.id]
  if (!r) return
  if (which === 'value') {
    copyWithToast(r.value, '第一值已复制到剪贴板')
  } else {
    copyWithToast(r.value2, '第二值已复制到剪贴板')
  }
}

function expiryState(c) {
  if (!c || !c.expires_at) return ''
  const t = new Date(c.expires_at).getTime()
  if (!Number.isFinite(t)) return ''
  if (t <= nowTick.value) return 'expired'
  if (c.expiring) return 'expiring'
  return ''
}

// ---------------- 端点弹窗 ----------------
const epModal = reactive({
  open: false,
  mode: 'create',
  editingId: null,
  busy: false,
  error: '',
  form: { name: '', method: 'GET', url: '', params_desc: '', notes: '' },
})

function openCreateEndpoint() {
  epModal.mode = 'create'
  epModal.editingId = null
  epModal.busy = false
  epModal.error = ''
  epModal.form = { name: '', method: 'GET', url: '', params_desc: '', notes: '' }
  epModal.open = true
}

function openEditEndpoint(ep) {
  epModal.mode = 'edit'
  epModal.editingId = ep.id
  epModal.busy = false
  epModal.error = ''
  epModal.form = {
    name: ep.name || '',
    method: ENDPOINT_METHODS.includes((ep.method || '').toUpperCase()) ? ep.method.toUpperCase() : 'GET',
    url: ep.url || '',
    params_desc: ep.params_desc || '',
    notes: ep.notes || '',
  }
  epModal.open = true
}

function closeEndpointModal() {
  if (epModal.busy) return
  epModal.open = false
  epModal.error = ''
}

async function submitEndpoint() {
  epModal.error = ''
  if (epModal.busy || !service.value) return
  const f = epModal.form
  const name = String(f.name ?? '').trim()
  const url = String(f.url ?? '').trim()
  const method = String(f.method || 'GET').toUpperCase()
  if (!name) {
    epModal.error = '请填写端点名称'
    return
  }
  if (runeLength(name) > 100) {
    epModal.error = '端点名称不能超过 100 个字符'
    return
  }
  if (!ENDPOINT_METHODS.includes(method)) {
    epModal.error = '请求方法不合法'
    return
  }
  if (!url) {
    epModal.error = '请填写端点 URL'
    return
  }
  if (url.length > 2048) {
    epModal.error = '端点 URL 不能超过 2048 个字符'
    return
  }
  if (!/^https?:\/\//i.test(url) && !url.startsWith('/')) {
    epModal.error = '端点 URL 须以 http://、https:// 或 / 开头'
    return
  }
  if (runeLength(f.params_desc) > 4000) {
    epModal.error = '参数说明不能超过 4000 个字符'
    return
  }
  if (runeLength(f.notes) > 4000) {
    epModal.error = '备注不能超过 4000 个字符'
    return
  }
  epModal.busy = true
  const input = { name, method, url, params_desc: f.params_desc, notes: f.notes }
  try {
    if (epModal.mode === 'create') {
      await api.createEndpoint(service.value.id, input)
      toastSuccess('端点已新增')
    } else {
      await api.updateEndpoint(epModal.editingId, input)
      toastSuccess('端点已更新')
    }
    epModal.open = false
    await load(true)
  } catch (err) {
    if (err && err.status === 401) return
    epModal.error = (err && err.message) || '保存端点失败'
  } finally {
    epModal.busy = false
  }
}

const epDelete = reactive({ target: null, busy: false })

function cancelDeleteEndpoint() {
  if (epDelete.busy) return
  epDelete.target = null
}

async function confirmDeleteEndpoint() {
  const ep = epDelete.target
  if (!ep || epDelete.busy) return
  epDelete.busy = true
  try {
    await api.deleteEndpoint(ep.id)
    toastSuccess(`已删除端点「${ep.name}」`)
    epDelete.target = null
    await load(true)
  } catch (err) {
    notifyError(err, '删除端点失败')
  } finally {
    epDelete.busy = false
  }
}

// ---------------- 凭据弹窗 ----------------
const crModal = reactive({
  open: false,
  mode: 'create',
  editingId: null,
  hadExpiry: false,
  busy: false,
  error: '',
  form: { type: 'key', name: '', secret: '', secret2: '', expiresLocal: '', notes: '' },
})

const credentialValueLabels = computed(() => {
  if (crModal.form.type === 'key') return { first: 'SecretId / Key ID', second: 'SecretKey / API Key' }
  if (crModal.form.type === 'basic') return { first: '用户名', second: '密码' }
  return { first: '标识', second: 'Bearer Token' }
})

function openCreateCredential() {
  crModal.mode = 'create'
  crModal.editingId = null
  crModal.hadExpiry = false
  crModal.busy = false
  crModal.error = ''
  crModal.form = { type: 'key', name: '', secret: '', secret2: '', expiresLocal: '', notes: '' }
  crModal.open = true
}

function openEditCredential(c) {
  crModal.mode = 'edit'
  crModal.editingId = c.id
  crModal.hadExpiry = !!c.expires_at
  crModal.busy = false
  crModal.error = ''
  crModal.form = {
    type: CREDENTIAL_TYPES.some((t) => t.value === c.type) ? c.type : 'key',
    name: c.name || '',
    secret: '',
    secret2: '',
    expiresLocal: toLocalInputValue(c.expires_at),
    notes: c.notes || '',
  }
  crModal.open = true
}

function closeCredentialModal() {
  if (crModal.busy) return
  crModal.open = false
  crModal.error = ''
  crModal.form.secret = ''
  crModal.form.secret2 = ''
}

async function submitCredential() {
  crModal.error = ''
  if (crModal.busy || !service.value) return
  const f = crModal.form
  const name = String(f.name ?? '').trim()
  const secret = String(f.secret ?? '')
  const secret2 = String(f.secret2 ?? '')
  if (!CREDENTIAL_TYPES.some((t) => t.value === f.type)) {
    crModal.error = '请选择凭据类型'
    return
  }
  if (!name) {
    crModal.error = '请填写凭据名称'
    return
  }
  if (runeLength(name) > 100) {
    crModal.error = '凭据名称不能超过 100 个字符'
    return
  }
  if (crModal.mode === 'create' && !secret2) {
    crModal.error = `请填写第二值（${credentialValueLabels.value.second}）`
    return
  }
  if (byteLength(secret) > 8192) {
    crModal.error = '第一值不能超过 8 KiB（8192 字节）'
    return
  }
  if (byteLength(secret2) > 8192) {
    crModal.error = '第二值不能超过 8 KiB（8192 字节）'
    return
  }
  if (byteLength(secret) + byteLength(secret2) > 16384) {
    crModal.error = '两个凭据值合计不能超过 16 KiB'
    return
  }
  if (runeLength(f.notes) > 4000) {
    crModal.error = '备注不能超过 4000 个字符'
    return
  }
  let expiresAt = null
  if (f.expiresLocal) {
    const iso = localInputToRFC3339(f.expiresLocal)
    if (!iso) {
      crModal.error = '到期时间格式不正确'
      return
    }
    if (new Date(iso).getTime() <= Date.now()) {
      crModal.error = '到期时间必须晚于当前时间'
      return
    }
    expiresAt = iso
  }
  crModal.busy = true
  const input = {
    type: f.type,
    name,
    // 更新时留空表示不修改对应值
    secret,
    secret2,
    expires_at: expiresAt,
    notes: f.notes,
  }
  try {
    if (crModal.mode === 'create') {
      await api.createCredential(service.value.id, input)
      crModal.form.secret = ''
      crModal.form.secret2 = ''
      toastSuccess('凭据已新增')
    } else {
      if (crModal.editingId != null) hideReveal(crModal.editingId)
      await api.updateCredential(crModal.editingId, input)
      crModal.form.secret = ''
      crModal.form.secret2 = ''
      toastSuccess('凭据已更新')
    }
    crModal.open = false
    await load(true)
  } catch (err) {
    if (err && err.status === 401) return
    crModal.error = (err && err.message) || '保存凭据失败'
  } finally {
    crModal.busy = false
  }
}

const crDelete = reactive({ target: null, busy: false })

function cancelDeleteCredential() {
  if (crDelete.busy) return
  crDelete.target = null
}

async function confirmDeleteCredential() {
  const c = crDelete.target
  if (!c || crDelete.busy) return
  crDelete.busy = true
  try {
    await api.deleteCredential(c.id)
    hideReveal(c.id)
    toastSuccess(`已删除凭据「${c.name}」`)
    crDelete.target = null
    await load(true)
  } catch (err) {
    notifyError(err, '删除凭据失败')
  } finally {
    crDelete.busy = false
  }
}

// ---------------- 删除整个服务 ----------------
const svcDeleteOpen = ref(false)
const svcDeleteBusy = ref(false)

function cancelDeleteService() {
  if (svcDeleteBusy.value) return
  svcDeleteOpen.value = false
}

async function confirmDeleteService() {
  if (!service.value || svcDeleteBusy.value) return
  svcDeleteBusy.value = true
  try {
    const s = service.value
    const res = await api.deleteService(s.id)
    const ep = Number(res && res.endpoints_deleted) || 0
    const cr = Number(res && res.credentials_deleted) || 0
    svcDeleteOpen.value = false
    clearAllReveals()
    toastSuccess(`已删除服务「${s.name}」，同时删除 ${ep} 个端点、${cr} 个凭据`)
    router.replace('/').catch(() => {})
  } catch (err) {
    notifyError(err, '删除服务失败')
  } finally {
    svcDeleteBusy.value = false
  }
}

watch(
  () => route.params.id,
  () => {
    if (!route.path.startsWith('/services/')) return
    clearAllReveals()
    epModal.open = false
    crModal.open = false
    load()
  }
)

onMounted(() => {
  tickTimer = setInterval(() => {
    nowTick.value = Date.now()
    autoHideExpired()
  }, 500)
  load()
})

onBeforeUnmount(() => {
  if (tickTimer) clearInterval(tickTimer)
  tickTimer = null
  clearAllReveals()
})
</script>

<template>
  <section class="page">
    <router-link to="/" class="back-link">← 返回资产列表</router-link>

    <div v-if="loading" class="loading-box">
      <span class="spinner" aria-hidden="true"></span>
      <span>正在加载服务详情…</span>
    </div>

    <div v-else-if="notFound" class="empty">
      <p class="empty-title">服务不存在</p>
      <p class="empty-desc">该服务可能已被删除，或链接中的 ID 不正确。</p>
      <div class="empty-actions">
        <router-link to="/" class="btn btn-primary">返回资产列表</router-link>
      </div>
    </div>

    <div v-else-if="loadError" class="alert alert-error stack" role="alert">
      <span>{{ loadError }}</span>
      <div><button type="button" class="btn btn-sm" @click="load()">重试</button></div>
    </div>

    <template v-else-if="service">
      <header class="detail-head">
        <div>
          <div class="detail-title-row">
            <h1 class="page-title">{{ service.name }}</h1>
            <span v-if="service.expiring" class="badge badge-warn">临近到期</span>
          </div>
          <p class="page-desc">
            ID #{{ service.id }} · 创建于 {{ formatTime(service.created_at) }} · 更新于 {{ formatTime(service.updated_at) }}
          </p>
        </div>
        <div class="detail-head-actions">
          <button type="button" class="btn btn-danger-ghost" @click="svcDeleteOpen = true">删除服务</button>
        </div>
      </header>

      <!-- 基本信息 -->
      <div class="panel">
        <div class="section-head">
          <h2 class="section-title">基本信息</h2>
          <span v-if="formDirty" class="badge badge-info">有未保存的修改</span>
        </div>
        <form class="form" novalidate @submit.prevent="saveService">
          <div class="field">
            <label class="field-label" for="sd-name">服务名称 <span class="req">*</span></label>
            <input id="sd-name" v-model="form.name" class="input" type="text" maxlength="100" autocomplete="off" />
          </div>
          <div class="form-grid-2">
            <div class="field">
              <label class="field-label" for="sd-website">官网地址</label>
              <input id="sd-website" v-model="form.website" class="input" type="url" placeholder="https://example.com" autocomplete="off" />
            </div>
            <div class="field">
              <label class="field-label" for="sd-console">控制台地址</label>
              <input id="sd-console" v-model="form.console_url" class="input" type="url" placeholder="https://console.example.com" autocomplete="off" />
            </div>
          </div>
          <div class="field">
            <label class="field-label" for="sd-docs">文档地址</label>
            <input id="sd-docs" v-model="form.docs_url" class="input" type="url" placeholder="https://docs.example.com" autocomplete="off" />
          </div>
          <div class="field">
            <label class="field-label" for="sd-tags">标签</label>
            <input id="sd-tags" v-model="form.tagsText" class="input" type="text" placeholder="多个标签用逗号分隔" autocomplete="off" />
            <p class="hint">保存时会整体替换标签集合；最多 20 个，单个不超过 50 个字符。</p>
            <div v-if="formTags.length" class="tag-row">
              <span v-for="t in formTags" :key="t" class="tag">{{ t }}</span>
            </div>
          </div>
          <div class="field">
            <label class="field-label" for="sd-notes">备注</label>
            <textarea id="sd-notes" v-model="form.notes" class="input textarea" rows="3" maxlength="4000"></textarea>
          </div>
          <div v-if="formError" class="alert alert-error" role="alert">{{ formError }}</div>
          <div class="form-actions">
            <button type="submit" class="btn btn-primary" :disabled="saveBusy || !formDirty">
              {{ saveBusy ? '保存中…' : '保存修改' }}
            </button>
            <button type="button" class="btn" :disabled="saveBusy || !formDirty" @click="resetForm">还原</button>
          </div>
        </form>
      </div>

      <!-- 端点 -->
      <div class="panel">
        <div class="section-head">
          <h2 class="section-title">端点 <span class="section-count">{{ service.endpoints.length }}</span></h2>
          <button type="button" class="btn btn-primary btn-sm" @click="openCreateEndpoint">＋ 新增端点</button>
        </div>
        <div v-if="!service.endpoints.length" class="muted-empty">还没有登记端点，点击「新增端点」添加。</div>
        <div v-else class="table-wrap">
          <table class="table">
            <thead>
              <tr>
                <th>名称</th>
                <th>方法</th>
                <th>URL</th>
                <th>参数 / 备注</th>
                <th class="col-actions">操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="ep in service.endpoints" :key="ep.id">
                <td>
                  <div class="cell-strong">{{ ep.name }}</div>
                  <div class="muted small">更新于 {{ formatTime(ep.updated_at) }}</div>
                </td>
                <td><span class="method-badge" :class="'method-' + ep.method">{{ ep.method }}</span></td>
                <td><code class="break-all">{{ ep.url }}</code></td>
                <td class="cell-notes">
                  <div v-if="ep.params_desc" class="pre-wrap">{{ ep.params_desc }}</div>
                  <span v-else class="muted">—</span>
                  <div v-if="ep.notes" class="muted small pre-wrap">{{ ep.notes }}</div>
                </td>
                <td class="col-actions">
                  <div class="row-actions">
                    <button type="button" class="btn btn-sm" @click="openEditEndpoint(ep)">编辑</button>
                    <button type="button" class="btn btn-sm btn-danger-ghost" @click="epDelete.target = ep">删除</button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- 凭据 -->
      <div class="panel">
        <div class="section-head">
          <h2 class="section-title">凭据 <span class="section-count">{{ service.credentials.length }}</span></h2>
          <button type="button" class="btn btn-primary btn-sm" @click="openCreateCredential">＋ 新增凭据</button>
        </div>
        <p class="hint section-hint">凭据默认脱敏显示。点击「显示」将调用 reveal 接口并写入审计，明文会在 30 秒后自动重新隐藏。</p>
        <div v-if="!service.credentials.length" class="muted-empty">还没有登记凭据，点击「新增凭据」添加。</div>
        <div v-else class="table-wrap">
          <table class="table cred-table">
            <thead>
              <tr>
                <th>名称</th>
                <th>类型</th>
                <th>凭据值</th>
                <th>到期时间</th>
                <th class="col-actions">操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="c in service.credentials" :key="c.id">
                <td>
                  <div class="cell-strong">{{ c.name }}</div>
                  <div v-if="c.notes" class="muted small pre-wrap">{{ c.notes }}</div>
                </td>
                <td><span class="badge badge-muted">{{ credentialTypeLabel(c.type) }}</span></td>
                <td class="cred-value-cell">
                  <template v-if="reveal[c.id]">
                    <div v-if="reveal[c.id].value" class="cred-value-line">
                      <span class="cred-value-label muted small">第一值</span>
                      <code class="secret-value">{{ reveal[c.id].value }}</code>
                      <button type="button" class="btn btn-sm" @click="copyRevealed(c, 'value')">复制</button>
                    </div>
                    <div class="cred-value-line">
                      <span class="cred-value-label muted small">第二值</span>
                      <code class="secret-value">{{ reveal[c.id].value2 }}</code>
                      <button type="button" class="btn btn-sm" @click="copyRevealed(c, 'value2')">复制</button>
                    </div>
                    <div class="reveal-meta">
                      <span class="badge badge-warn">{{ remainingSeconds(c.id) }} 秒后自动隐藏</span>
                    </div>
                  </template>
                  <template v-else>
                    <div v-if="c.masked" class="cred-value-line">
                      <span class="cred-value-label muted small">第一值</span>
                      <code class="masked">{{ c.masked }}</code>
                    </div>
                    <div v-if="c.masked2" class="cred-value-line">
                      <span class="cred-value-label muted small">第二值</span>
                      <code class="masked">{{ c.masked2 }}</code>
                    </div>
                    <code v-if="!c.masked && !c.masked2" class="masked">****</code>
                  </template>
                </td>
                <td>
                  <template v-if="c.expires_at">
                    <span :class="{ 'text-danger': expiryState(c) }">{{ formatTime(c.expires_at) }}</span>
                    <div v-if="expiryState(c) === 'expired'"><span class="badge badge-danger">已过期</span></div>
                    <div v-else-if="expiryState(c) === 'expiring'"><span class="badge badge-warn">临近到期</span></div>
                  </template>
                  <span v-else class="muted">永不过期</span>
                </td>
                <td class="col-actions">
                  <div class="row-actions">
                    <button type="button" class="btn btn-sm" :disabled="!!revealing[c.id]" @click="toggleReveal(c)">
                      {{ reveal[c.id] ? '隐藏' : revealing[c.id] ? '读取中…' : '显示' }}
                    </button>
                    <button type="button" class="btn btn-sm" :disabled="!!revealing[c.id]" @click="openEditCredential(c)">编辑</button>
                    <button type="button" class="btn btn-sm btn-danger-ghost" @click="crDelete.target = c">删除</button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <p class="hint">若脱敏值显示为 <code>****</code> 且无法显示明文，可能是主密钥与数据不匹配（例如导入了其他实例的数据）。</p>
      </div>
    </template>

    <!-- 端点新增 / 编辑 -->
    <Modal
      :open="epModal.open"
      :title="epModal.mode === 'create' ? '新增端点' : '编辑端点'"
      size="lg"
      :busy="epModal.busy"
      @close="closeEndpointModal"
    >
      <form id="endpoint-form" class="form" novalidate @submit.prevent="submitEndpoint">
        <div class="form-grid-2">
          <div class="field">
            <label class="field-label" for="ep-name">端点名称 <span class="req">*</span></label>
            <input id="ep-name" v-model="epModal.form.name" class="input" type="text" maxlength="100" autocomplete="off" placeholder="例如：创建订单" />
          </div>
          <div class="field">
            <label class="field-label" for="ep-method">请求方法 <span class="req">*</span></label>
            <select id="ep-method" v-model="epModal.form.method" class="input select">
              <option v-for="m in ENDPOINT_METHODS" :key="m" :value="m">{{ m }}</option>
            </select>
          </div>
        </div>
        <div class="field">
          <label class="field-label" for="ep-url">URL <span class="req">*</span></label>
          <input
            id="ep-url"
            v-model="epModal.form.url"
            class="input mono"
            type="text"
            maxlength="2048"
            autocomplete="off"
            spellcheck="false"
            placeholder="https://api.example.com/v1/orders 或 /v1/orders"
          />
          <p class="hint">须以 http://、https:// 或 / 开头；同一服务内 方法 + URL 不能重复。</p>
        </div>
        <div class="field">
          <label class="field-label" for="ep-params">参数说明</label>
          <textarea id="ep-params" v-model="epModal.form.params_desc" class="input textarea" rows="3" maxlength="4000" placeholder="请求参数、请求体格式等（可选）"></textarea>
        </div>
        <div class="field">
          <label class="field-label" for="ep-notes">备注</label>
          <textarea id="ep-notes" v-model="epModal.form.notes" class="input textarea" rows="2" maxlength="4000" placeholder="补充说明（可选）"></textarea>
        </div>
        <div v-if="epModal.error" class="alert alert-error" role="alert">{{ epModal.error }}</div>
      </form>
      <template #footer>
        <button type="button" class="btn" :disabled="epModal.busy" @click="closeEndpointModal">取消</button>
        <button type="submit" form="endpoint-form" class="btn btn-primary" :disabled="epModal.busy">
          {{ epModal.busy ? '保存中…' : epModal.mode === 'create' ? '新增端点' : '保存端点' }}
        </button>
      </template>
    </Modal>

    <!-- 凭据新增 / 编辑 -->
    <Modal
      :open="crModal.open"
      :title="crModal.mode === 'create' ? '新增凭据' : '编辑凭据'"
      size="lg"
      :busy="crModal.busy"
      @close="closeCredentialModal"
    >
      <form id="credential-form" class="form" novalidate autocomplete="off" @submit.prevent="submitCredential">
        <div class="form-grid-2">
          <div class="field">
            <label class="field-label" for="cr-name">凭据名称 <span class="req">*</span></label>
            <input id="cr-name" v-model="crModal.form.name" class="input" type="text" maxlength="100" autocomplete="off" placeholder="例如：生产环境 Key" />
          </div>
          <div class="field">
            <label class="field-label" for="cr-type">类型 <span class="req">*</span></label>
            <select id="cr-type" v-model="crModal.form.type" class="input select">
              <option v-for="t in CREDENTIAL_TYPES" :key="t.value" :value="t.value">{{ t.label }}</option>
            </select>
          </div>
        </div>
        <div class="field">
          <label class="field-label" for="cr-secret">
            第一值 · {{ credentialValueLabels.first }}
            <span class="muted small">（可选{{ crModal.mode === 'edit' ? '，留空表示不修改' : '' }}）</span>
          </label>
          <textarea
            id="cr-secret"
            v-model="crModal.form.secret"
            class="input textarea mono"
            rows="2"
            autocomplete="off"
            autocapitalize="off"
            spellcheck="false"
            :placeholder="crModal.mode === 'edit' ? '留空表示保持原第一值不变；填写则覆盖原值' : `填写${credentialValueLabels.first}（可留空）`"
          ></textarea>
          <p class="hint">标识类值，如 SecretId、用户名；留空则不保存第一值。最大 8 KiB。</p>
        </div>
        <div class="field">
          <label class="field-label" for="cr-secret2">
            第二值 · {{ credentialValueLabels.second }}
            <span v-if="crModal.mode === 'create'" class="req">*</span>
            <span v-else class="muted small">（留空表示不修改）</span>
          </label>
          <textarea
            id="cr-secret2"
            v-model="crModal.form.secret2"
            class="input textarea mono"
            rows="2"
            autocomplete="off"
            autocapitalize="off"
            spellcheck="false"
            :placeholder="crModal.mode === 'edit' ? '留空表示保持原第二值不变；填写则覆盖原值' : `填写${credentialValueLabels.second}`"
          ></textarea>
          <p class="hint">敏感值，创建时必填；提交后立即加密存储，之后仅显示脱敏值。最大 8 KiB。</p>
        </div>
        <div class="field">
          <label class="field-label" for="cr-expires">到期时间</label>
          <input id="cr-expires" v-model="crModal.form.expiresLocal" class="input input-datetime" type="datetime-local" />
          <p class="hint">
            按本地时区选择，提交时转换为 UTC；留空表示永不过期，非空须晚于当前时间。{{ crModal.mode === 'edit' && crModal.hadExpiry && crModal.form.expiresLocal === '' ? '（已清空到期时间，保存后将清除到期日）' : '' }}
          </p>
        </div>
        <div class="field">
          <label class="field-label" for="cr-notes">备注</label>
          <textarea id="cr-notes" v-model="crModal.form.notes" class="input textarea" rows="2" maxlength="4000" placeholder="用途、所属账号等（可选）"></textarea>
        </div>
        <div v-if="crModal.error" class="alert alert-error" role="alert">{{ crModal.error }}</div>
      </form>
      <template #footer>
        <button type="button" class="btn" :disabled="crModal.busy" @click="closeCredentialModal">取消</button>
        <button type="submit" form="credential-form" class="btn btn-primary" :disabled="crModal.busy">
          {{ crModal.busy ? '保存中…' : crModal.mode === 'create' ? '新增凭据' : '保存凭据' }}
        </button>
      </template>
    </Modal>

    <!-- 删除端点确认 -->
    <ConfirmDialog
      :open="!!epDelete.target"
      title="删除端点"
      confirm-text="确认删除"
      danger
      :loading="epDelete.busy"
      @confirm="confirmDeleteEndpoint"
      @cancel="cancelDeleteEndpoint"
    >
      <template v-if="epDelete.target">
        <p>确定删除端点「<strong>{{ epDelete.target.name }}</strong>」？</p>
        <p class="confirm-warn"><span class="method-badge" :class="'method-' + epDelete.target.method">{{ epDelete.target.method }}</span> <code class="break-all">{{ epDelete.target.url }}</code></p>
        <p class="muted small">删除后不可恢复。</p>
      </template>
    </ConfirmDialog>

    <!-- 删除凭据确认 -->
    <ConfirmDialog
      :open="!!crDelete.target"
      title="删除凭据"
      confirm-text="确认删除"
      danger
      :loading="crDelete.busy"
      @confirm="confirmDeleteCredential"
      @cancel="cancelDeleteCredential"
    >
      <template v-if="crDelete.target">
        <p>确定删除凭据「<strong>{{ crDelete.target.name }}</strong>」？</p>
        <p class="confirm-warn">删除后密文将被永久移除，不可恢复。</p>
      </template>
    </ConfirmDialog>

    <!-- 删除服务确认 -->
    <ConfirmDialog
      :open="svcDeleteOpen"
      title="删除服务"
      confirm-text="确认删除"
      danger
      :loading="svcDeleteBusy"
      @confirm="confirmDeleteService"
      @cancel="cancelDeleteService"
    >
      <template v-if="service">
        <p>确定删除服务「<strong>{{ service.name }}</strong>」？</p>
        <p class="confirm-warn">
          将同时删除 <strong>{{ service.endpoints.length }}</strong> 个端点、<strong>{{ service.credentials.length }}</strong> 个凭据及其标签，此操作不可恢复。
        </p>
      </template>
    </ConfirmDialog>
  </section>
</template>

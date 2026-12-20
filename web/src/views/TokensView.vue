<script setup>
import { ref, reactive, onMounted } from 'vue'
import { api, copyWithToast } from '../api.js'
import { toastSuccess, notifyError } from '../toast.js'
import { formatTime, runeLength } from '../utils.js'
import Modal from '../components/Modal.vue'
import ConfirmDialog from '../components/ConfirmDialog.vue'

const tokens = ref([])
const loading = ref(true)
const loadError = ref('')
const toggling = reactive({})

function normalizeToken(t) {
  const o = t && typeof t === 'object' ? t : {}
  return {
    ...o,
    allow_cred_read: !!o.allow_cred_read,
    allow_cred_write: !!o.allow_cred_write,
    last_used_at: o.last_used_at || null,
    revoked_at: o.revoked_at || null,
  }
}

async function load(silent = false) {
  if (!silent) {
    loading.value = true
    loadError.value = ''
  }
  try {
    const res = await api.listTokens()
    const list = res && Array.isArray(res.items) ? res.items : []
    tokens.value = list.map(normalizeToken)
  } catch (err) {
    if (err && err.status === 401) return
    if (silent) notifyError(err, '刷新 Token 列表失败')
    else {
      loadError.value = (err && err.message) || '加载 Token 列表失败'
      tokens.value = []
    }
  } finally {
    if (!silent) loading.value = false
  }
}

onMounted(() => load())

function applyToken(id, updated, fallback) {
  const idx = tokens.value.findIndex((t) => t.id === id)
  if (idx < 0) return
  const base = tokens.value[idx]
  const merged = { ...base, ...(fallback || {}) }
  if (updated && typeof updated === 'object' && updated.id != null) Object.assign(merged, updated)
  tokens.value[idx] = normalizeToken(merged)
}

function isActive(tk) {
  return !tk.revoked_at
}

// ---------------- 新建 Token ----------------
const createOpen = ref(false)
const createName = ref('')
const createError = ref('')
const createBusy = ref(false)

function openCreate() {
  createName.value = ''
  createError.value = ''
  createBusy.value = false
  createOpen.value = true
}

function closeCreate() {
  if (createBusy.value) return
  createOpen.value = false
  createError.value = ''
}

async function submitCreate() {
  createError.value = ''
  if (createBusy.value) return
  const name = createName.value.trim()
  if (!name) {
    createError.value = '请填写 Token 名称'
    return
  }
  if (runeLength(name) > 100) {
    createError.value = 'Token 名称不能超过 100 个字符'
    return
  }
  createBusy.value = true
  try {
    const res = await api.createToken(name)
    const plaintext = res && typeof res.plaintext === 'string' ? res.plaintext : ''
    createOpen.value = false
    createName.value = ''
    await load(true)
    if (!plaintext) {
      notifyError(null, 'Token 已创建，但服务端未返回明文，请检查列表')
      return
    }
    plainText.value = plaintext
    plainToken.value = res.token ? normalizeToken(res.token) : null
    plainOpen.value = true
  } catch (err) {
    if (err && err.status === 401) return
    createError.value = (err && err.message) || '创建 Token 失败'
  } finally {
    createBusy.value = false
  }
}

// 明文仅展示一次：关闭后立即从内存清除
const plainOpen = ref(false)
const plainText = ref('')
const plainToken = ref(null)

function closePlain() {
  plainOpen.value = false
  plainText.value = ''
  plainToken.value = null
}

// ---------------- 重命名 ----------------
const renameOpen = ref(false)
const renameTarget = ref(null)
const renameName = ref('')
const renameError = ref('')
const renameBusy = ref(false)

function openRename(tk) {
  if (!isActive(tk)) return
  renameTarget.value = tk
  renameName.value = tk.name || ''
  renameError.value = ''
  renameBusy.value = false
  renameOpen.value = true
}

function closeRename() {
  if (renameBusy.value) return
  renameOpen.value = false
  renameTarget.value = null
  renameError.value = ''
}

async function submitRename() {
  renameError.value = ''
  if (renameBusy.value || !renameTarget.value) return
  const name = renameName.value.trim()
  if (!name) {
    renameError.value = '请填写 Token 名称'
    return
  }
  if (runeLength(name) > 100) {
    renameError.value = 'Token 名称不能超过 100 个字符'
    return
  }
  renameBusy.value = true
  const target = renameTarget.value
  try {
    const updated = await api.updateToken(target.id, { name })
    applyToken(target.id, updated, { name })
    toastSuccess('Token 已重命名')
    renameOpen.value = false
    renameTarget.value = null
  } catch (err) {
    if (err && err.status === 401) return
    renameError.value = (err && err.message) || '重命名失败'
  } finally {
    renameBusy.value = false
  }
}

// ---------------- 开关切换（PATCH 部分字段） ----------------
async function toggleFlag(tk, field, value) {
  if (!isActive(tk)) return
  const key = tk.id + ':' + field
  if (toggling[key]) return
  toggling[key] = true
  const prev = tk[field]
  tk[field] = value
  try {
    const updated = await api.updateToken(tk.id, { [field]: value })
    applyToken(tk.id, updated, { [field]: value })
    if (field === 'allow_cred_read') {
      toastSuccess(value ? `已允许 Token「${tk.name}」读取凭据明文` : `已禁止 Token「${tk.name}」读取凭据明文`)
    } else {
      toastSuccess(value ? `已允许 Token「${tk.name}」通过 MCP 登记凭据（add_credential）` : `已禁止 Token「${tk.name}」通过 MCP 登记凭据（add_credential）`)
    }
  } catch (err) {
    tk[field] = prev
    notifyError(err, '更新 Token 失败')
  } finally {
    delete toggling[key]
  }
}

// ---------------- 吊销 ----------------
const revokeTarget = ref(null)
const revokeBusy = ref(false)

function askRevoke(tk) {
  if (!isActive(tk)) return
  revokeTarget.value = tk
}

function cancelRevoke() {
  if (revokeBusy.value) return
  revokeTarget.value = null
}

async function confirmRevoke() {
  const tk = revokeTarget.value
  if (!tk || revokeBusy.value) return
  revokeBusy.value = true
  try {
    await api.revokeToken(tk.id)
    toastSuccess(`已吊销 Token「${tk.name}」，该 Token 立即失效`)
    revokeTarget.value = null
    await load(true)
  } catch (err) {
    notifyError(err, '吊销 Token 失败')
  } finally {
    revokeBusy.value = false
  }
}
</script>

<template>
  <section class="page">
    <header class="page-head">
      <div>
        <h1 class="page-title">Token 管理</h1>
        <p class="page-desc">管理 Agent 访问 MCP 端点（<code>/mcp</code>）所使用的 Bearer Token</p>
      </div>
      <button type="button" class="btn btn-primary" @click="openCreate">＋ 新建 Token</button>
    </header>

    <div class="alert alert-info">
      MCP 客户端需携带请求头 <code>Authorization: Bearer &lt;Token&gt;</code> 访问 <code>/mcp</code>。
      「凭据读」开关允许该 Token 在 <code>get_api</code> 中获取凭据明文（会写入审计）；
      「凭据写」开关允许该 Agent 通过 MCP 登记凭据（<code>add_credential</code>），默认关闭。
    </div>

    <div v-if="loadError" class="alert alert-error stack" role="alert">
      <span>{{ loadError }}</span>
      <div><button type="button" class="btn btn-sm" @click="load()">重试</button></div>
    </div>

    <div v-else-if="loading" class="loading-box">
      <span class="spinner" aria-hidden="true"></span>
      <span>正在加载 Token 列表…</span>
    </div>

    <div v-else-if="tokens.length === 0" class="empty">
      <p class="empty-title">还没有创建任何 Token</p>
      <p class="empty-desc">新建 Token 后即可在 MCP 客户端中接入本服务；明文仅创建时展示一次。</p>
      <div class="empty-actions">
        <button type="button" class="btn btn-primary" @click="openCreate">＋ 新建 Token</button>
      </div>
    </div>

    <div v-else class="panel panel-flush">
      <div class="table-wrap">
        <table class="table token-table">
          <thead>
            <tr>
              <th>名称</th>
              <th>前缀</th>
              <th>凭据读</th>
              <th>
                凭据写
                <span class="th-note">允许登记凭据</span>
              </th>
              <th>最后使用</th>
              <th>状态</th>
              <th class="col-actions">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="tk in tokens" :key="tk.id" :class="{ 'row-revoked': !isActive(tk) }">
              <td>
                <div class="cell-strong">{{ tk.name }}</div>
                <div class="muted small">创建于 {{ formatTime(tk.created_at) }}</div>
              </td>
              <td><code>{{ tk.token_prefix }}…</code></td>
              <td>
                <label class="switch" :title="isActive(tk) ? '允许该 Token 读取凭据明文' : '已吊销的 Token 不可修改'">
                  <input
                    type="checkbox"
                    :checked="tk.allow_cred_read"
                    :disabled="!isActive(tk) || !!toggling[tk.id + ':allow_cred_read']"
                    :aria-label="`允许 Token ${tk.name} 读取凭据明文`"
                    @change="toggleFlag(tk, 'allow_cred_read', $event.target.checked)"
                  />
                  <span class="switch-track" aria-hidden="true"></span>
                  <span class="switch-label">{{ tk.allow_cred_read ? '允许' : '禁止' }}</span>
                </label>
              </td>
              <td>
                <label class="switch" :title="isActive(tk) ? '允许该 Agent 通过 MCP 登记凭据（add_credential）' : '已吊销的 Token 不可修改'">
                  <input
                    type="checkbox"
                    :checked="tk.allow_cred_write"
                    :disabled="!isActive(tk) || !!toggling[tk.id + ':allow_cred_write']"
                    :aria-label="`允许 Token ${tk.name} 通过 MCP 登记凭据（add_credential）`"
                    @change="toggleFlag(tk, 'allow_cred_write', $event.target.checked)"
                  />
                  <span class="switch-track" aria-hidden="true"></span>
                  <span class="switch-label">{{ tk.allow_cred_write ? '允许' : '禁止' }}</span>
                </label>
              </td>
              <td>
                <span v-if="tk.last_used_at">{{ formatTime(tk.last_used_at) }}</span>
                <span v-else class="muted">从未使用</span>
              </td>
              <td>
                <template v-if="isActive(tk)">
                  <span class="badge badge-ok">有效</span>
                </template>
                <template v-else>
                  <span class="badge badge-danger">已吊销</span>
                  <div class="muted small">{{ formatTime(tk.revoked_at) }}</div>
                </template>
              </td>
              <td class="col-actions">
                <div class="row-actions">
                  <button type="button" class="btn btn-sm" :disabled="!isActive(tk)" @click="openRename(tk)">重命名</button>
                  <button v-if="isActive(tk)" type="button" class="btn btn-sm btn-danger-ghost" @click="askRevoke(tk)">吊销</button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 新建 Token -->
    <Modal :open="createOpen" title="新建 Token" size="md" :busy="createBusy" @close="closeCreate">
      <form id="token-create-form" class="form" novalidate @submit.prevent="submitCreate">
        <div class="field">
          <label class="field-label" for="tk-name">Token 名称 <span class="req">*</span></label>
          <input
            id="tk-name"
            v-model="createName"
            class="input"
            type="text"
            maxlength="100"
            autocomplete="off"
            placeholder="例如：claude-desktop"
          />
          <p class="hint">名称用于在审计日志中标识调用来源；1–100 个字符。</p>
        </div>
        <div v-if="createError" class="alert alert-error" role="alert">{{ createError }}</div>
      </form>
      <template #footer>
        <button type="button" class="btn" :disabled="createBusy" @click="closeCreate">取消</button>
        <button type="submit" form="token-create-form" class="btn btn-primary" :disabled="createBusy">
          {{ createBusy ? '创建中…' : '创建 Token' }}
        </button>
      </template>
    </Modal>

    <!-- 仅展示一次的明文 -->
    <Modal :open="plainOpen" title="Token 已创建" size="md" persistent @close="closePlain">
      <div class="stack">
        <div class="alert alert-warn" role="alert">
          <strong>请立即复制并妥善保存。</strong>Token 明文仅显示这一次，关闭后将无法再次查看（服务端只保存前缀与哈希）。
        </div>
        <dl v-if="plainToken" class="kv kv-compact">
          <div>
            <dt>名称</dt>
            <dd>{{ plainToken.name }}</dd>
          </div>
          <div>
            <dt>前缀</dt>
            <dd><code>{{ plainToken.token_prefix }}…</code></dd>
          </div>
        </dl>
        <div class="token-plain-box">
          <code class="token-plain">{{ plainText }}</code>
        </div>
        <div>
          <button type="button" class="btn btn-primary" @click="copyWithToast(plainText, 'Token 已复制到剪贴板')">复制 Token</button>
        </div>
      </div>
      <template #footer>
        <button type="button" class="btn" @click="closePlain">我已保存，关闭</button>
      </template>
    </Modal>

    <!-- 重命名 -->
    <Modal :open="renameOpen" :title="renameTarget ? `重命名 Token：${renameTarget.name}` : '重命名 Token'" size="md" :busy="renameBusy" @close="closeRename">
      <form id="token-rename-form" class="form" novalidate @submit.prevent="submitRename">
        <div class="field">
          <label class="field-label" for="tk-rename">新名称 <span class="req">*</span></label>
          <input id="tk-rename" v-model="renameName" class="input" type="text" maxlength="100" autocomplete="off" />
        </div>
        <div v-if="renameError" class="alert alert-error" role="alert">{{ renameError }}</div>
      </form>
      <template #footer>
        <button type="button" class="btn" :disabled="renameBusy" @click="closeRename">取消</button>
        <button type="submit" form="token-rename-form" class="btn btn-primary" :disabled="renameBusy">
          {{ renameBusy ? '保存中…' : '保存名称' }}
        </button>
      </template>
    </Modal>

    <!-- 吊销确认 -->
    <ConfirmDialog
      :open="!!revokeTarget"
      title="吊销 Token"
      confirm-text="确认吊销"
      danger
      :loading="revokeBusy"
      @confirm="confirmRevoke"
      @cancel="cancelRevoke"
    >
      <template v-if="revokeTarget">
        <p>确定吊销 Token「<strong>{{ revokeTarget.name }}</strong>」（前缀 <code>{{ revokeTarget.token_prefix }}…</code>）？</p>
        <p class="confirm-warn">吊销后该 Token 立即失效，且不可恢复；使用它的 MCP 客户端将收到 401。</p>
      </template>
    </ConfirmDialog>
  </section>
</template>

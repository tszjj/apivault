<script setup>
import { ref, reactive, computed, watch, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api } from '../api.js'
import { toastSuccess, notifyError } from '../toast.js'
import { formatTime, parseTags, buildServiceInput, safeHttpUrl } from '../utils.js'
import Modal from '../components/Modal.vue'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import Pagination from '../components/Pagination.vue'

const route = useRoute()
const router = useRouter()

const PAGE_SIZES = [10, 20, 50, 100]

const state = reactive({ q: '', tag: '', page: 1, pageSize: 20 })
const qInput = ref('')
const tagFilter = ref('')

const items = ref([])
const total = ref(0)
const loading = ref(false)
const loadError = ref('')
const knownTags = ref([])

const expanded = reactive({}) // id -> { loading, error, endpoints }

function parseQuery() {
  const qy = route.query || {}
  const p = Number.parseInt(typeof qy.page === 'string' ? qy.page : '', 10)
  const ps = Number.parseInt(typeof qy.page_size === 'string' ? qy.page_size : '', 10)
  return {
    q: typeof qy.q === 'string' ? qy.q : '',
    tag: typeof qy.tag === 'string' ? qy.tag : '',
    page: Number.isFinite(p) && p >= 1 ? p : 1,
    pageSize: PAGE_SIZES.includes(ps) ? ps : 20,
  }
}

function buildQuery(s) {
  const qy = {}
  if (s.q) qy.q = s.q
  if (s.tag) qy.tag = s.tag
  if (s.page > 1) qy.page = String(s.page)
  if (s.pageSize !== 20) qy.page_size = String(s.pageSize)
  return qy
}

function syncFromRoute() {
  const s = parseQuery()
  state.q = s.q
  state.tag = s.tag
  state.page = s.page
  state.pageSize = s.pageSize
  qInput.value = s.q
  tagFilter.value = s.tag
}

let reqSeq = 0

async function load() {
  const seq = ++reqSeq
  loading.value = true
  loadError.value = ''
  try {
    const res = await api.listServices({
      q: state.q,
      tag: state.tag,
      page: state.page,
      pageSize: state.pageSize,
    })
    if (seq !== reqSeq) return
    const list = res && Array.isArray(res.items) ? res.items : []
    const newTotal = Number(res && res.total) || 0
    const totalPages = Math.max(1, Math.ceil(newTotal / Math.max(1, state.pageSize)))
    if (state.page > totalPages) {
      // 当前页已超出范围（例如删除后），回退到最后一页重新加载
      applyQuery({ q: state.q, tag: state.tag, page: totalPages, pageSize: state.pageSize })
      return
    }
    items.value = list
    total.value = newTotal
    mergeTags(list)
  } catch (err) {
    if (seq !== reqSeq) return
    if (err && err.status === 401) return
    loadError.value = (err && err.message) || '加载资产列表失败'
    items.value = []
    total.value = 0
  } finally {
    if (seq === reqSeq) loading.value = false
  }
}

function mergeTags(list) {
  const set = new Set(knownTags.value)
  for (const it of list) {
    if (it && Array.isArray(it.tags)) {
      for (const t of it.tags) {
        if (typeof t === 'string' && t) set.add(t)
      }
    }
  }
  // 管理端没有 list_tags 接口：用已加载资产的标签聚合出筛选项
  knownTags.value = [...set].sort((a, b) => a.localeCompare(b, 'zh-CN'))
}

const tagOptions = computed(() => {
  const set = new Set(knownTags.value)
  if (state.tag) set.add(state.tag)
  if (tagFilter.value) set.add(tagFilter.value)
  return [...set].sort((a, b) => a.localeCompare(b, 'zh-CN'))
})

function applyQuery(next) {
  const nq = buildQuery(next)
  const cq = buildQuery(state)
  if (JSON.stringify(nq) === JSON.stringify(cq)) {
    syncFromRoute()
    load()
    return
  }
  router.replace({ path: '/', query: nq }).catch(() => {})
}

function applyFilters() {
  applyQuery({ q: qInput.value.trim(), tag: tagFilter.value, page: 1, pageSize: state.pageSize })
}

function resetFilters() {
  qInput.value = ''
  tagFilter.value = ''
  applyQuery({ q: '', tag: '', page: 1, pageSize: state.pageSize })
}

function filterByTag(tag) {
  tagFilter.value = tag
  applyQuery({ q: state.q, tag, page: 1, pageSize: state.pageSize })
}

function onTagSelectChange(e) {
  tagFilter.value = e && e.target ? e.target.value : ''
  applyFilters()
}

function onPageChange(p) {
  applyQuery({ q: state.q, tag: state.tag, page: p, pageSize: state.pageSize })
}

function onPageSizeChange(ps) {
  applyQuery({ q: state.q, tag: state.tag, page: 1, pageSize: ps })
}

function retryLoad() {
  load()
}

watch(
  () => route.query,
  () => {
    if (route.path !== '/') return
    syncFromRoute()
    load()
  }
)

onMounted(() => {
  syncFromRoute()
  load()
})

// ---- 展开端点（按需加载详情） ----
async function toggleExpand(item) {
  if (expanded[item.id]) {
    delete expanded[item.id]
    return
  }
  expanded[item.id] = { loading: true, error: '', endpoints: [] }
  try {
    const detail = await api.getService(item.id)
    const eps = detail && Array.isArray(detail.endpoints) ? detail.endpoints : []
    expanded[item.id] = { loading: false, error: '', endpoints: eps }
  } catch (err) {
    if (err && err.status === 401) {
      delete expanded[item.id]
      return
    }
    expanded[item.id] = { loading: false, error: (err && err.message) || '加载端点失败', endpoints: [] }
  }
}

// ---- 新建服务 ----
const createOpen = ref(false)
const createBusy = ref(false)
const createError = ref('')
const createForm = reactive({ name: '', website: '', console_url: '', docs_url: '', notes: '', tagsText: '' })
const createTags = computed(() => parseTags(createForm.tagsText))

function openCreate() {
  createForm.name = ''
  createForm.website = ''
  createForm.console_url = ''
  createForm.docs_url = ''
  createForm.notes = ''
  createForm.tagsText = ''
  createError.value = ''
  createBusy.value = false
  createOpen.value = true
}

function closeCreate() {
  if (createBusy.value) return
  createOpen.value = false
}

async function submitCreate() {
  createError.value = ''
  if (createBusy.value) return
  const built = buildServiceInput(createForm)
  if (built.error) {
    createError.value = built.error
    return
  }
  createBusy.value = true
  try {
    const created = await api.createService(built.input)
    createOpen.value = false
    toastSuccess(`已创建服务「${built.input.name}」`)
    if (created && created.id) {
      router.push(`/services/${created.id}`)
    } else {
      applyQuery({ q: '', tag: '', page: 1, pageSize: state.pageSize })
    }
  } catch (err) {
    if (err && err.status === 401) return
    createError.value = (err && err.message) || '创建服务失败'
  } finally {
    createBusy.value = false
  }
}

// ---- 删除服务 ----
const deleteTarget = ref(null)
const deleteBusy = ref(false)

function askDelete(item) {
  deleteTarget.value = item
}

function cancelDelete() {
  if (deleteBusy.value) return
  deleteTarget.value = null
}

async function confirmDelete() {
  const item = deleteTarget.value
  if (!item || deleteBusy.value) return
  deleteBusy.value = true
  try {
    const res = await api.deleteService(item.id)
    const ep = Number(res && res.endpoints_deleted) || 0
    const cr = Number(res && res.credentials_deleted) || 0
    toastSuccess(`已删除服务「${item.name}」，同时删除 ${ep} 个端点、${cr} 个凭据`)
    delete expanded[item.id]
    deleteTarget.value = null
    await load()
  } catch (err) {
    notifyError(err, '删除服务失败')
  } finally {
    deleteBusy.value = false
  }
}
</script>

<template>
  <section class="page">
    <header class="page-head">
      <div>
        <h1 class="page-title">资产</h1>
        <p class="page-desc">管理已登记的 API 服务、端点与凭据</p>
      </div>
      <button type="button" class="btn btn-primary" @click="openCreate">＋ 新建服务</button>
    </header>

    <div class="panel filter-bar">
      <form class="filter-form" @submit.prevent="applyFilters">
        <div class="field grow">
          <label class="field-label" for="svc-q">关键词</label>
          <input
            id="svc-q"
            v-model="qInput"
            class="input"
            type="search"
            maxlength="100"
            placeholder="服务名 / 标签 / 端点名 / URL"
            enterkeyhint="search"
          />
        </div>
        <div class="field">
          <label class="field-label" for="svc-tag">标签</label>
          <select id="svc-tag" :value="tagFilter" class="input select" @change="onTagSelectChange">
            <option value="">全部标签</option>
            <option v-for="t in tagOptions" :key="t" :value="t">{{ t }}</option>
          </select>
        </div>
        <div class="filter-actions">
          <button type="submit" class="btn btn-primary">搜索</button>
          <button type="button" class="btn" :disabled="loading" @click="resetFilters">重置</button>
        </div>
      </form>
    </div>

    <div class="result-line">
      <span v-if="!loadError">共 <strong>{{ total }}</strong> 个服务</span>
      <span v-if="state.q" class="filter-chip">关键词：{{ state.q }}</span>
      <span v-if="state.tag" class="filter-chip">标签：{{ state.tag }}</span>
      <span v-if="loading" class="muted small loading-inline"><span class="spinner spinner-sm" aria-hidden="true"></span> 加载中…</span>
    </div>

    <div v-if="loadError" class="alert alert-error stack" role="alert">
      <span>{{ loadError }}</span>
      <div><button type="button" class="btn btn-sm" @click="retryLoad">重试</button></div>
    </div>

    <div v-else-if="loading && items.length === 0" class="loading-box">
      <span class="spinner" aria-hidden="true"></span>
      <span>正在加载资产列表…</span>
    </div>

    <div v-else-if="items.length === 0" class="empty">
      <p class="empty-title">{{ state.q || state.tag ? '没有符合条件的服务' : '还没有登记任何 API 服务' }}</p>
      <p class="empty-desc">{{ state.q || state.tag ? '试试更换关键词或清除筛选条件。' : '点击「新建服务」开始登记你的第一个 API 资产。' }}</p>
      <div class="empty-actions">
        <button v-if="state.q || state.tag" type="button" class="btn" @click="resetFilters">清除筛选</button>
        <button type="button" class="btn btn-primary" @click="openCreate">＋ 新建服务</button>
      </div>
    </div>

    <div v-else class="card-grid" :class="{ 'is-dim': loading }">
      <article v-for="item in items" :key="item.id" class="card svc-card">
        <div class="svc-card-head">
          <router-link :to="'/services/' + item.id" class="svc-name">{{ item.name }}</router-link>
          <span v-if="item.expiring" class="badge badge-warn" title="存在临近到期的凭据">临近到期</span>
        </div>

        <div v-if="item.tags && item.tags.length" class="tag-row">
          <button
            v-for="t in item.tags"
            :key="t"
            type="button"
            class="tag tag-btn"
            :class="{ 'tag-active': t === state.tag }"
            :title="'按标签筛选：' + t"
            @click="filterByTag(t)"
          >
            {{ t }}
          </button>
        </div>

        <p v-if="item.notes" class="svc-notes">{{ item.notes }}</p>

        <dl class="svc-meta">
          <div>
            <dt>端点</dt>
            <dd>{{ item.endpoint_count }}</dd>
          </div>
          <div>
            <dt>凭据</dt>
            <dd>{{ item.credential_count }}</dd>
          </div>
          <div class="svc-meta-time">
            <dt>更新于</dt>
            <dd>{{ formatTime(item.updated_at) }}</dd>
          </div>
        </dl>

        <div v-if="safeHttpUrl(item.website) || safeHttpUrl(item.docs_url) || safeHttpUrl(item.console_url)" class="svc-links">
          <a v-if="safeHttpUrl(item.website)" :href="safeHttpUrl(item.website)" target="_blank" rel="noopener noreferrer">官网 ↗</a>
          <a v-if="safeHttpUrl(item.console_url)" :href="safeHttpUrl(item.console_url)" target="_blank" rel="noopener noreferrer">控制台 ↗</a>
          <a v-if="safeHttpUrl(item.docs_url)" :href="safeHttpUrl(item.docs_url)" target="_blank" rel="noopener noreferrer">文档 ↗</a>
        </div>

        <div class="svc-actions">
          <router-link :to="'/services/' + item.id" class="btn btn-sm btn-primary">详情 / 编辑</router-link>
          <button
            type="button"
            class="btn btn-sm"
            :aria-expanded="!!expanded[item.id]"
            @click="toggleExpand(item)"
          >
            {{ expanded[item.id] ? '收起端点' : `展开端点（${item.endpoint_count}）` }}
          </button>
          <button type="button" class="btn btn-sm btn-danger-ghost" @click="askDelete(item)">删除</button>
        </div>

        <div v-if="expanded[item.id]" class="svc-expand">
          <div v-if="expanded[item.id].loading" class="muted small">正在加载端点…</div>
          <div v-else-if="expanded[item.id].error" class="alert alert-error">{{ expanded[item.id].error }}</div>
          <ul v-else-if="expanded[item.id].endpoints.length" class="ep-inline-list">
            <li v-for="ep in expanded[item.id].endpoints" :key="ep.id" class="ep-inline">
              <span class="method-badge" :class="'method-' + ep.method">{{ ep.method }}</span>
              <span class="ep-inline-name">{{ ep.name }}</span>
              <code class="ep-inline-url">{{ ep.url }}</code>
            </li>
          </ul>
          <div v-else class="muted small">
            该服务还没有登记端点。
            <router-link :to="'/services/' + item.id">前往详情添加</router-link>
          </div>
        </div>
      </article>
    </div>

    <Pagination
      v-if="!loadError && (total > 0 || state.page > 1)"
      :page="state.page"
      :page-size="state.pageSize"
      :total="total"
      :page-sizes="PAGE_SIZES"
      :disabled="loading"
      @update:page="onPageChange"
      @update:page-size="onPageSizeChange"
    />

    <!-- 新建服务 -->
    <Modal :open="createOpen" title="新建服务" size="lg" :busy="createBusy" @close="closeCreate">
      <form id="create-service-form" class="form" novalidate @submit.prevent="submitCreate">
        <div class="field">
          <label class="field-label" for="cs-name">服务名称 <span class="req">*</span></label>
          <input
            id="cs-name"
            v-model="createForm.name"
            class="input"
            type="text"
            maxlength="100"
            autocomplete="off"
            placeholder="例如：OpenAI API"
          />
        </div>
        <div class="form-grid-2">
          <div class="field">
            <label class="field-label" for="cs-website">官网地址</label>
            <input id="cs-website" v-model="createForm.website" class="input" type="url" placeholder="https://example.com" autocomplete="off" />
          </div>
          <div class="field">
            <label class="field-label" for="cs-console">控制台地址</label>
            <input id="cs-console" v-model="createForm.console_url" class="input" type="url" placeholder="https://console.example.com" autocomplete="off" />
          </div>
        </div>
        <div class="field">
          <label class="field-label" for="cs-docs">文档地址</label>
          <input id="cs-docs" v-model="createForm.docs_url" class="input" type="url" placeholder="https://docs.example.com" autocomplete="off" />
        </div>
        <div class="field">
          <label class="field-label" for="cs-tags">标签</label>
          <input id="cs-tags" v-model="createForm.tagsText" class="input" type="text" placeholder="多个标签用逗号分隔，例如：AI, 支付" autocomplete="off" />
          <p class="hint">最多 20 个标签，单个不超过 50 个字符，重复标签会自动去重。</p>
          <div v-if="createTags.length" class="tag-row">
            <span v-for="t in createTags" :key="t" class="tag">{{ t }}</span>
          </div>
        </div>
        <div class="field">
          <label class="field-label" for="cs-notes">备注</label>
          <textarea id="cs-notes" v-model="createForm.notes" class="input textarea" rows="3" maxlength="4000" placeholder="用途、负责人等补充说明（可选）"></textarea>
        </div>
        <div v-if="createError" class="alert alert-error" role="alert">{{ createError }}</div>
      </form>
      <template #footer>
        <button type="button" class="btn" :disabled="createBusy" @click="closeCreate">取消</button>
        <button type="submit" form="create-service-form" class="btn btn-primary" :disabled="createBusy">
          {{ createBusy ? '创建中…' : '创建服务' }}
        </button>
      </template>
    </Modal>

    <!-- 删除服务二次确认 -->
    <ConfirmDialog
      :open="!!deleteTarget"
      title="删除服务"
      confirm-text="确认删除"
      danger
      :loading="deleteBusy"
      @confirm="confirmDelete"
      @cancel="cancelDelete"
    >
      <template v-if="deleteTarget">
        <p>确定删除服务「<strong>{{ deleteTarget.name }}</strong>」？</p>
        <p class="confirm-warn">
          将同时删除 <strong>{{ deleteTarget.endpoint_count }}</strong> 个端点、<strong>{{ deleteTarget.credential_count }}</strong> 个凭据，此操作不可恢复。
        </p>
      </template>
    </ConfirmDialog>
  </section>
</template>

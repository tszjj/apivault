<script setup>
import { ref, reactive, watch, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api } from '../api.js'
import {
  formatTime,
  toLocalInputValue,
  localInputToRFC3339,
  localInputToRFC3339MinuteEnd,
  actionLabel,
  sourceTypeLabel,
} from '../utils.js'
import Pagination from '../components/Pagination.vue'

const route = useRoute()
const router = useRouter()

const PAGE_SIZES = [10, 20, 50, 100]

// 已生效的筛选条件（与 URL 查询参数同步，便于刷新/前进后退保留状态）
const state = reactive({ from: '', to: '', sourceType: '', sourceName: '', action: '', page: 1, pageSize: 20 })
// 表单输入态（datetime-local 为本地的 YYYY-MM-DDTHH:mm）
const inputs = reactive({ fromLocal: '', toLocal: '', sourceType: '', sourceName: '', action: '' })

const items = ref([])
const total = ref(0)
const loading = ref(false)
const loadError = ref('')
const formError = ref('')

function parseIntSafe(v) {
  const n = Number.parseInt(typeof v === 'string' ? v : '', 10)
  return Number.isFinite(n) ? n : NaN
}

function parseQuery() {
  const qy = route.query || {}
  const p = parseIntSafe(qy.page)
  const ps = parseIntSafe(qy.page_size)
  return {
    from: typeof qy.from === 'string' ? qy.from : '',
    to: typeof qy.to === 'string' ? qy.to : '',
    sourceType: typeof qy.source_type === 'string' ? qy.source_type : '',
    sourceName: typeof qy.source_name === 'string' ? qy.source_name : '',
    action: typeof qy.action === 'string' ? qy.action : '',
    page: Number.isFinite(p) && p >= 1 ? p : 1,
    pageSize: PAGE_SIZES.includes(ps) ? ps : 20,
  }
}

function buildQuery(s) {
  const qy = {}
  if (s.from) qy.from = s.from
  if (s.to) qy.to = s.to
  if (s.sourceType) qy.source_type = s.sourceType
  if (s.sourceName) qy.source_name = s.sourceName
  if (s.action) qy.action = s.action
  if (s.page > 1) qy.page = String(s.page)
  if (s.pageSize !== 20) qy.page_size = String(s.pageSize)
  return qy
}

function syncFromRoute() {
  const s = parseQuery()
  state.from = s.from
  state.to = s.to
  state.sourceType = s.sourceType
  state.sourceName = s.sourceName
  state.action = s.action
  state.page = s.page
  state.pageSize = s.pageSize
  inputs.fromLocal = toLocalInputValue(s.from)
  inputs.toLocal = toLocalInputValue(s.to)
  inputs.sourceType = s.sourceType
  inputs.sourceName = s.sourceName
  inputs.action = s.action
}

let reqSeq = 0

async function load() {
  const seq = ++reqSeq
  loading.value = true
  loadError.value = ''
  try {
    const res = await api.listAudit({
      from: state.from,
      to: state.to,
      source_type: state.sourceType,
      source_name: state.sourceName,
      action: state.action,
      page: state.page,
      page_size: state.pageSize,
    })
    if (seq !== reqSeq) return
    const list = res && Array.isArray(res.items) ? res.items : []
    const newTotal = Number(res && res.total) || 0
    const totalPages = Math.max(1, Math.ceil(newTotal / Math.max(1, state.pageSize)))
    if (state.page > totalPages) {
      applyQuery({ ...state, page: totalPages })
      return
    }
    items.value = list
    total.value = newTotal
  } catch (err) {
    if (seq !== reqSeq) return
    if (err && err.status === 401) return
    loadError.value = (err && err.message) || '加载审计日志失败'
    items.value = []
    total.value = 0
  } finally {
    if (seq === reqSeq) loading.value = false
  }
}

function applyQuery(next) {
  const nq = buildQuery(next)
  const cq = buildQuery(state)
  if (JSON.stringify(nq) === JSON.stringify(cq)) {
    syncFromRoute()
    load()
    return
  }
  router.replace({ path: '/audit', query: nq }).catch(() => {})
}

function applyFilters() {
  formError.value = ''
  const from = inputs.fromLocal ? localInputToRFC3339(inputs.fromLocal) : ''
  const to = inputs.toLocal ? localInputToRFC3339MinuteEnd(inputs.toLocal) : ''
  if (inputs.fromLocal && !from) {
    formError.value = '开始时间格式不正确'
    return
  }
  if (inputs.toLocal && !to) {
    formError.value = '结束时间格式不正确'
    return
  }
  if (from && to && from > to) {
    formError.value = '开始时间不能晚于结束时间'
    return
  }
  applyQuery({
    from,
    to,
    sourceType: inputs.sourceType,
    sourceName: inputs.sourceName.trim(),
    action: inputs.action.trim(),
    page: 1,
    pageSize: state.pageSize,
  })
}

function resetFilters() {
  formError.value = ''
  inputs.fromLocal = ''
  inputs.toLocal = ''
  inputs.sourceType = ''
  inputs.sourceName = ''
  inputs.action = ''
  applyQuery({ from: '', to: '', sourceType: '', sourceName: '', action: '', page: 1, pageSize: state.pageSize })
}

function onPageChange(p) {
  applyQuery({ ...state, page: p })
}

function onPageSizeChange(ps) {
  applyQuery({ ...state, page: 1, pageSize: ps })
}

const hasFilter = () => !!(state.from || state.to || state.sourceType || state.sourceName || state.action)

watch(
  () => route.query,
  () => {
    if (route.path !== '/audit') return
    syncFromRoute()
    load()
  }
)

onMounted(() => {
  syncFromRoute()
  load()
})
</script>

<template>
  <section class="page">
    <header class="page-head">
      <div>
        <h1 class="page-title">审计日志</h1>
        <p class="page-desc">管理端操作与 MCP 工具调用记录（只追加，不可修改）</p>
      </div>
      <button type="button" class="btn" :disabled="loading" @click="load">刷新</button>
    </header>

    <div class="panel filter-bar">
      <form class="filter-form filter-form-audit" novalidate @submit.prevent="applyFilters">
        <div class="field">
          <label class="field-label" for="au-from">开始时间</label>
          <input id="au-from" v-model="inputs.fromLocal" class="input input-datetime" type="datetime-local" />
        </div>
        <div class="field">
          <label class="field-label" for="au-to">结束时间</label>
          <input id="au-to" v-model="inputs.toLocal" class="input input-datetime" type="datetime-local" />
        </div>
        <div class="field">
          <label class="field-label" for="au-source-type">来源类型</label>
          <select id="au-source-type" v-model="inputs.sourceType" class="input select">
            <option value="">全部</option>
            <option value="admin">admin（管理端）</option>
            <option value="mcp">mcp（Agent）</option>
            <option value="system">system（系统）</option>
          </select>
        </div>
        <div class="field">
          <label class="field-label" for="au-source-name">来源名 / Token 名</label>
          <input id="au-source-name" v-model="inputs.sourceName" class="input" type="text" maxlength="100" placeholder="admin / Token 名称" autocomplete="off" />
        </div>
        <div class="field">
          <label class="field-label" for="au-action">动作</label>
          <input id="au-action" v-model="inputs.action" class="input" type="text" maxlength="100" placeholder="如 credential.reveal" autocomplete="off" spellcheck="false" />
        </div>
        <div class="filter-actions">
          <button type="submit" class="btn btn-primary" :disabled="loading">查询</button>
          <button type="button" class="btn" :disabled="loading" @click="resetFilters">重置</button>
        </div>
      </form>
      <p class="hint">时间按本地时区选择，提交时转换为 UTC RFC3339；结束时间包含所选分钟内的全部记录。</p>
      <div v-if="formError" class="alert alert-error" role="alert">{{ formError }}</div>
    </div>

    <div class="result-line">
      <span v-if="!loadError">共 <strong>{{ total }}</strong> 条记录</span>
      <span v-if="state.sourceType" class="filter-chip">来源类型：{{ state.sourceType }}</span>
      <span v-if="state.sourceName" class="filter-chip">来源名：{{ state.sourceName }}</span>
      <span v-if="state.action" class="filter-chip">动作：{{ state.action }}</span>
      <span v-if="state.from" class="filter-chip">起：{{ formatTime(state.from) }}</span>
      <span v-if="state.to" class="filter-chip">止：{{ formatTime(state.to) }}</span>
      <span v-if="loading" class="muted small loading-inline"><span class="spinner spinner-sm" aria-hidden="true"></span> 加载中…</span>
    </div>

    <div v-if="loadError" class="alert alert-error stack" role="alert">
      <span>{{ loadError }}</span>
      <div><button type="button" class="btn btn-sm" @click="load">重试</button></div>
    </div>

    <div v-else-if="loading && items.length === 0" class="loading-box">
      <span class="spinner" aria-hidden="true"></span>
      <span>正在加载审计日志…</span>
    </div>

    <div v-else-if="items.length === 0" class="empty">
      <p class="empty-title">{{ hasFilter() ? '没有符合条件的审计记录' : '暂无审计记录' }}</p>
      <p class="empty-desc">{{ hasFilter() ? '试试放宽时间范围或清除筛选条件。' : '管理端写操作与 MCP 工具调用都会记录在这里。' }}</p>
      <div v-if="hasFilter()" class="empty-actions">
        <button type="button" class="btn" @click="resetFilters">清除筛选</button>
      </div>
    </div>

    <div v-else class="panel panel-flush" :class="{ 'is-dim': loading }">
      <div class="table-wrap">
        <table class="table audit-table">
          <thead>
            <tr>
              <th>时间</th>
              <th>来源</th>
              <th>动作</th>
              <th>对象</th>
              <th>摘要</th>
              <th>状态</th>
              <th>耗时</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="log in items" :key="log.id">
              <td class="nowrap">
                <div>{{ formatTime(log.ts) }}</div>
                <div v-if="log.request_id" class="muted small mono" :title="'请求 ID：' + log.request_id">{{ log.request_id }}</div>
              </td>
              <td>
                <span class="badge" :class="log.source_type === 'mcp' ? 'badge-info' : log.source_type === 'admin' ? 'badge-muted' : 'badge-muted'">
                  {{ sourceTypeLabel(log.source_type) }}
                </span>
                <div v-if="log.source_name" class="small source-name">{{ log.source_name }}</div>
              </td>
              <td>
                <code class="action-code">{{ log.action }}</code>
                <div v-if="actionLabel(log.action)" class="muted small">{{ actionLabel(log.action) }}</div>
              </td>
              <td>
                <template v-if="log.object_type || log.object_id">
                  <span class="small">{{ log.object_type || '—' }}</span>
                  <span v-if="log.object_id" class="muted small"> #{{ log.object_id }}</span>
                </template>
                <span v-else class="muted">—</span>
              </td>
              <td class="summary-cell">
                <span v-if="log.summary" class="summary-text" :title="log.summary">{{ log.summary }}</span>
                <span v-else class="muted">—</span>
              </td>
              <td>
                <span v-if="log.status === 'ok'" class="badge badge-ok">成功</span>
                <span v-else-if="log.status === 'error'" class="badge badge-danger">失败</span>
                <span v-else class="badge badge-muted">{{ log.status || '—' }}</span>
              </td>
              <td class="nowrap">{{ log.duration_ms }} ms</td>
            </tr>
          </tbody>
        </table>
      </div>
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
  </section>
</template>

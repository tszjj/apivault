<script setup>
import { computed } from 'vue'

const props = defineProps({
  page: { type: Number, default: 1 },
  pageSize: { type: Number, default: 20 },
  total: { type: Number, default: 0 },
  pageSizes: { type: Array, default: () => [10, 20, 50, 100] },
  disabled: { type: Boolean, default: false },
})

const emit = defineEmits(['update:page', 'update:pageSize'])

const totalPages = computed(() => Math.max(1, Math.ceil((Number(props.total) || 0) / Math.max(1, props.pageSize))))

const pages = computed(() => {
  const tp = totalPages.value
  const cur = props.page
  const set = new Set([1, tp, cur - 1, cur, cur + 1])
  const nums = [...set].filter((n) => n >= 1 && n <= tp).sort((a, b) => a - b)
  const out = []
  let prev = 0
  for (const n of nums) {
    if (prev && n - prev > 1) out.push('gap')
    out.push(n)
    prev = n
  }
  return out
})

function go(target) {
  if (props.disabled) return
  const p = Number(target)
  if (!Number.isFinite(p) || p < 1 || p > totalPages.value || p === props.page) return
  emit('update:page', p)
}

function onSizeChange(e) {
  const v = Number(e.target.value)
  if (Number.isFinite(v) && v > 0 && v !== props.pageSize) emit('update:pageSize', v)
}
</script>

<template>
  <div class="pagination">
    <span class="pagination-info">共 {{ total }} 条 · 第 {{ page }} / {{ totalPages }} 页</span>
    <div class="pagination-controls">
      <label class="pagination-size">
        每页
        <select class="input select select-sm" :value="pageSize" :disabled="disabled" aria-label="每页条数" @change="onSizeChange">
          <option v-for="s in pageSizes" :key="s" :value="s">{{ s }}</option>
        </select>
        条
      </label>
      <button type="button" class="btn btn-sm" :disabled="disabled || page <= 1" @click="go(page - 1)">上一页</button>
      <template v-for="(p, i) in pages" :key="i">
        <span v-if="p === 'gap'" class="pagination-gap" aria-hidden="true">…</span>
        <button
          v-else
          type="button"
          class="btn btn-sm page-num"
          :class="{ 'is-current': p === page }"
          :disabled="disabled"
          :aria-current="p === page ? 'page' : undefined"
          @click="go(p)"
        >
          {{ p }}
        </button>
      </template>
      <button type="button" class="btn btn-sm" :disabled="disabled || page >= totalPages" @click="go(page + 1)">下一页</button>
    </div>
  </div>
</template>

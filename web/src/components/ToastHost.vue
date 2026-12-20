<script setup>
import { toasts, dismissToast } from '../toast.js'
</script>

<template>
  <div class="toast-host" aria-live="polite" aria-atomic="false">
    <div
      v-for="t in toasts"
      :key="t.id"
      class="toast"
      :class="'toast-' + t.type"
      :role="t.type === 'error' ? 'alert' : 'status'"
    >
      <span class="toast-icon" aria-hidden="true">{{ t.type === 'success' ? '✓' : t.type === 'error' ? '!' : 'i' }}</span>
      <span class="toast-msg">{{ t.message }}</span>
      <button type="button" class="toast-close" aria-label="关闭提示" @click="dismissToast(t.id)">×</button>
    </div>
  </div>
</template>

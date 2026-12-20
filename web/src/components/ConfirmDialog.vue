<script setup>
import Modal from './Modal.vue'

defineProps({
  open: { type: Boolean, default: false },
  title: { type: String, default: '请确认' },
  confirmText: { type: String, default: '确认' },
  cancelText: { type: String, default: '取消' },
  danger: { type: Boolean, default: false },
  loading: { type: Boolean, default: false },
})

const emit = defineEmits(['confirm', 'cancel'])
</script>

<template>
  <Modal :open="open" :title="title" size="sm" :busy="loading" @close="emit('cancel')">
    <div class="confirm-text">
      <slot />
    </div>
    <template #footer>
      <button type="button" class="btn" :disabled="loading" @click="emit('cancel')">{{ cancelText }}</button>
      <button
        type="button"
        class="btn"
        :class="danger ? 'btn-danger' : 'btn-primary'"
        :disabled="loading"
        @click="emit('confirm')"
      >
        {{ loading ? '处理中…' : confirmText }}
      </button>
    </template>
  </Modal>
</template>

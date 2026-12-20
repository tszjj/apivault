<script setup>
import { watch, onBeforeUnmount, nextTick, ref } from 'vue'

const props = defineProps({
  open: { type: Boolean, default: false },
  title: { type: String, default: '' },
  size: { type: String, default: 'md' }, // sm | md | lg
  // persistent=true 时：点击遮罩与 Esc 不关闭（仍可通过右上角关闭按钮或底部按钮显式关闭）
  persistent: { type: Boolean, default: false },
  busy: { type: Boolean, default: false },
})

const emit = defineEmits(['close'])
const panel = ref(null)

function requestClose() {
  if (props.persistent || props.busy) return
  emit('close')
}

function closeByButton() {
  if (props.busy) return
  emit('close')
}

function onKeydown(e) {
  if (e.key === 'Escape') {
    e.stopPropagation()
    requestClose()
  }
}

function cleanup() {
  document.removeEventListener('keydown', onKeydown)
  // 等 DOM 更新后再判断是否还有其他弹窗，避免误移除 body 的滚动锁
  nextTick(() => {
    if (!document.querySelector('.modal-backdrop')) document.body.classList.remove('modal-open')
  })
}

watch(
  () => props.open,
  async (visible) => {
    if (visible) {
      document.addEventListener('keydown', onKeydown)
      document.body.classList.add('modal-open')
      await nextTick()
      if (panel.value && typeof panel.value.focus === 'function') panel.value.focus()
    } else {
      cleanup()
    }
  }
)

onBeforeUnmount(cleanup)
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop" @mousedown.self="requestClose">
      <div
        ref="panel"
        class="modal-panel"
        :class="'modal-' + size"
        role="dialog"
        aria-modal="true"
        :aria-label="title"
        tabindex="-1"
      >
        <header class="modal-head">
          <h2 class="modal-title">{{ title }}</h2>
          <button type="button" class="modal-x" aria-label="关闭弹窗" :disabled="busy" @click="closeByButton">×</button>
        </header>
        <div class="modal-body">
          <slot />
        </div>
        <footer v-if="$slots.footer" class="modal-foot">
          <slot name="footer" />
        </footer>
      </div>
    </div>
  </Teleport>
</template>

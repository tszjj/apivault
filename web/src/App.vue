<script setup>
import { ref, computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { auth, clearAuth } from './auth.js'
import { api } from './api.js'
import { notifyError } from './toast.js'
import ToastHost from './components/ToastHost.vue'

const route = useRoute()
const router = useRouter()
const loggingOut = ref(false)

const showNav = computed(() => auth.authenticated && !(route.meta && route.meta.public))
const assetsActive = computed(() => route.path === '/' || route.path.startsWith('/services/'))
const tokensActive = computed(() => route.path.startsWith('/tokens'))
const auditActive = computed(() => route.path.startsWith('/audit'))
const settingsActive = computed(() => route.path.startsWith('/settings'))

async function handleLogout() {
  if (loggingOut.value) return
  loggingOut.value = true
  try {
    await api.logout()
  } catch (err) {
    if (!err || err.status !== 401) notifyError(err, '退出登录失败')
  } finally {
    clearAuth()
    loggingOut.value = false
    router.replace('/login').catch(() => {})
  }
}
</script>

<template>
  <div class="app-shell">
    <header v-if="showNav" class="topbar">
      <div class="topbar-inner">
        <router-link to="/" class="brand" aria-label="API Vault 管理台首页">
          <span class="brand-mark" aria-hidden="true">AV</span>
          <span class="brand-name">API Vault <span class="brand-sub">管理台</span></span>
        </router-link>
        <nav class="nav" aria-label="主导航">
          <router-link to="/" class="nav-link" :class="{ active: assetsActive }">资产</router-link>
          <router-link to="/tokens" class="nav-link" active-class="active" :class="{ active: tokensActive }">Token</router-link>
          <router-link to="/audit" class="nav-link" active-class="active" :class="{ active: auditActive }">审计</router-link>
          <router-link to="/settings" class="nav-link" active-class="active" :class="{ active: settingsActive }">设置</router-link>
        </nav>
        <button type="button" class="btn btn-ghost btn-sm nav-logout" :disabled="loggingOut" @click="handleLogout">
          {{ loggingOut ? '退出中…' : '退出' }}
        </button>
      </div>
    </header>
    <main class="main" :class="{ 'main-auth': !showNav }">
      <router-view />
    </main>
    <ToastHost />
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api } from '../api.js'
import { markAuthenticated } from '../auth.js'
import { toastSuccess } from '../toast.js'
import { passwordProblem, safeRedirect } from '../utils.js'

const route = useRoute()
const router = useRouter()

const checking = ref(true)
const checkError = ref('')
const setupComplete = ref(true)
const busy = ref(false)
const formError = ref('')
const notice = ref('')

const loginForm = reactive({ password: '' })
const setupForm = reactive({ token: '', password: '', confirm: '' })

async function loadStatus() {
  checking.value = true
  checkError.value = ''
  try {
    const res = await api.authStatus()
    setupComplete.value = !!(res && res.setup_complete)
  } catch (err) {
    checkError.value = (err && err.message) || '无法获取初始化状态'
  } finally {
    checking.value = false
  }
}

onMounted(loadStatus)

function goHome() {
  router.replace(safeRedirect(route.query.redirect)).catch(() => {})
}

async function submitLogin() {
  formError.value = ''
  notice.value = ''
  if (!loginForm.password) {
    formError.value = '请输入管理员密码'
    return
  }
  if (busy.value) return
  busy.value = true
  try {
    const res = await api.login(loginForm.password)
    loginForm.password = ''
    markAuthenticated()
    toastSuccess('登录成功')
    goHome()
  } catch (err) {
    loginForm.password = ''
    let msg = (err && err.message) || '登录失败，请重试'
    if (err && err.status === 429) msg = `${msg}（登录失败次数过多，请稍后再试）`
    formError.value = msg
  } finally {
    busy.value = false
  }
}

async function submitSetup() {
  formError.value = ''
  notice.value = ''
  const token = setupForm.token.trim()
  if (!token) {
    formError.value = '请输入服务端启动日志中的一次性 setup token'
    return
  }
  const pwdIssue = passwordProblem(setupForm.password)
  if (pwdIssue) {
    formError.value = pwdIssue
    return
  }
  if (setupForm.password !== setupForm.confirm) {
    formError.value = '两次输入的密码不一致'
    return
  }
  if (busy.value) return
  busy.value = true
  const password = setupForm.password
  try {
    await api.setup(token, password)
    setupForm.token = ''
    setupForm.password = ''
    setupForm.confirm = ''
    setupComplete.value = true
    // 初始化成功后自动尝试登录，失败则提示手动登录
    try {
      await api.login(password)
      markAuthenticated()
      toastSuccess('初始化完成，已自动登录')
      goHome()
    } catch {
      notice.value = '初始化完成，请使用刚设置的密码登录'
      toastSuccess('初始化完成，请登录')
    }
  } catch (err) {
    formError.value = (err && err.message) || '初始化失败，请重试'
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="auth-wrap">
    <div class="auth-card">
      <div class="auth-brand">
        <span class="brand-mark brand-mark-lg" aria-hidden="true">AV</span>
        <div>
          <h1 class="auth-title">API Vault</h1>
          <p class="auth-sub">API 资产管理工具 · 超管控制台</p>
        </div>
      </div>

      <div v-if="checking" class="loading-box">
        <span class="spinner" aria-hidden="true"></span>
        <span>正在检查初始化状态…</span>
      </div>

      <div v-else-if="checkError" class="stack">
        <div class="alert alert-error" role="alert">{{ checkError }}</div>
        <button type="button" class="btn btn-primary btn-block" @click="loadStatus">重试</button>
      </div>

      <template v-else-if="!setupComplete">
        <div class="alert alert-info">
          首次使用：请输入服务端启动日志中输出的一次性 <code>setup_token</code>，并设置超级管理员密码。
        </div>
        <form class="form" novalidate @submit.prevent="submitSetup">
          <div class="field">
            <label class="field-label" for="setup-token">Setup Token</label>
            <input
              id="setup-token"
              v-model="setupForm.token"
              class="input mono"
              type="text"
              autocomplete="off"
              spellcheck="false"
              placeholder="启动日志中的 setup_token"
            />
          </div>
          <div class="field">
            <label class="field-label" for="setup-password">设置管理员密码</label>
            <input
              id="setup-password"
              v-model="setupForm.password"
              class="input"
              type="password"
              autocomplete="new-password"
              placeholder="至少 10 位，需同时包含字母和数字"
            />
            <p class="hint">密码长度至少 10 个字符，且必须同时包含字母与数字。</p>
          </div>
          <div class="field">
            <label class="field-label" for="setup-confirm">确认密码</label>
            <input
              id="setup-confirm"
              v-model="setupForm.confirm"
              class="input"
              type="password"
              autocomplete="new-password"
              placeholder="再次输入密码"
            />
          </div>
          <div v-if="formError" class="alert alert-error" role="alert">{{ formError }}</div>
          <div v-if="notice" class="alert alert-success" role="status">{{ notice }}</div>
          <button type="submit" class="btn btn-primary btn-block" :disabled="busy">
            {{ busy ? '初始化中…' : '初始化并进入管理台' }}
          </button>
        </form>
      </template>

      <template v-else>
        <form class="form" novalidate @submit.prevent="submitLogin">
          <div class="field">
            <label class="field-label" for="login-password">管理员密码</label>
            <input
              id="login-password"
              v-model="loginForm.password"
              class="input"
              type="password"
              autocomplete="current-password"
              placeholder="请输入管理员密码"
            />
          </div>
          <div v-if="formError" class="alert alert-error" role="alert">{{ formError }}</div>
          <div v-if="notice" class="alert alert-success" role="status">{{ notice }}</div>
          <button type="submit" class="btn btn-primary btn-block" :disabled="busy">
            {{ busy ? '登录中…' : '登录' }}
          </button>
        </form>
      </template>

      <p class="auth-foot">会话 Cookie 仅限本机管理使用，请勿在公共设备上保持登录。</p>
    </div>
  </div>
</template>

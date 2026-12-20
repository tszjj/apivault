import { createRouter, createWebHistory } from 'vue-router'
import { auth, markAuthenticated, clearAuth } from './auth.js'
import { api } from './api.js'
import LoginView from './views/LoginView.vue'
import ServicesView from './views/ServicesView.vue'
import ServiceDetailView from './views/ServiceDetailView.vue'
import TokensView from './views/TokensView.vue'
import AuditView from './views/AuditView.vue'
import SettingsView from './views/SettingsView.vue'

const routes = [
  { path: '/login', name: 'login', component: LoginView, meta: { public: true, title: '登录' } },
  { path: '/', name: 'services', component: ServicesView, meta: { title: '资产' } },
  { path: '/services/:id', name: 'service-detail', component: ServiceDetailView, meta: { title: '资产详情' } },
  { path: '/tokens', name: 'tokens', component: TokensView, meta: { title: 'Token 管理' } },
  { path: '/audit', name: 'audit', component: AuditView, meta: { title: '审计日志' } },
  { path: '/settings', name: 'settings', component: SettingsView, meta: { title: '设置' } },
  { path: '/:pathMatch(.*)*', redirect: '/' },
]

export const router = createRouter({
  history: createWebHistory(),
  routes,
  scrollBehavior() {
    return { top: 0 }
  },
})

function loginLocation(to) {
  const loc = { path: '/login' }
  if (to && to.fullPath && to.fullPath !== '/' && !to.fullPath.startsWith('/login')) {
    loc.query = { redirect: to.fullPath }
  }
  return loc
}

// 路由守卫：非 /login 页面首次进入前调用 /api/v1/auth/me 校验会话，401 跳转登录。
router.beforeEach(async (to) => {
  if (to.meta.public) {
    if (auth.authenticated) return { path: '/' }
    return true
  }
  if (!auth.checked) {
    try {
      await api.me()
      markAuthenticated()
    } catch {
      clearAuth()
    }
  }
  if (!auth.authenticated) {
    return loginLocation(to)
  }
  return true
})

router.afterEach((to) => {
  const base = 'API Vault 管理台'
  document.title = to.meta && to.meta.title ? `${to.meta.title} · ${base}` : base
})

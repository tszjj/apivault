import { createApp } from 'vue'
import App from './App.vue'
import { router } from './router.js'
import { onUnauthorized } from './api.js'
import './styles.css'

// 非 auth 接口返回 401 时（会话失效/过期），api 层已清空登录态，这里负责跳回登录页。
onUnauthorized(() => {
  const current = router.currentRoute.value
  if (!current || current.path !== '/login') {
    const loc = { path: '/login' }
    if (current && current.fullPath && current.fullPath !== '/') loc.query = { redirect: current.fullPath }
    router.replace(loc).catch(() => {})
  }
})

createApp(App).use(router).mount('#app')

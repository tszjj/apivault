import { reactive } from 'vue'

// 仅保存前端登录态标记（内存），不向 localStorage / sessionStorage 写入任何数据。
export const auth = reactive({
  checked: false,
  authenticated: false,
})

export function markAuthenticated() {
  auth.checked = true
  auth.authenticated = true
}

export function clearAuth() {
  auth.checked = true
  auth.authenticated = false
}

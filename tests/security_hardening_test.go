package tests

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// AUD2-001：未认证 /mcp 请求洪泛必须被限速，且鉴权失败审计按 IP 采样
// ---------------------------------------------------------------------------

// TestMcpUnauthenticatedFloodIsRateLimited 验证同 IP 连续 60 次无效 Token 的 POST /mcp：
// 1) 出现 429 且带 Retry-After；
// 2) 新增的 mcp.auth 审计行数有上界（按 IP 采样：60s 窗口内同 IP 只写 1 条）。
func TestMcpUnauthenticatedFloodIsRateLimited(t *testing.T) {
	srv := startServer(t, serverOpts{
		InitialAdminPassword: testAdminPassword,
		// 收紧未认证限速参数（IP 限速沿用按 Token 的限流参数），使 429 可确定性复现。
		RateLimitRPM:   1,
		RateLimitBurst: 5,
	})
	admin := newClient(t, srv.BaseURL, true)
	admin.mustLogin(testAdminPassword)

	before := countAuditAction(t, admin, "source_type=mcp", "mcp.auth")

	const flood = 60
	statusCount := map[int]int{}
	rateLimited := 0
	for i := 0; i < flood; i++ {
		r := mcpRawPOST(t, srv.BaseURL, "avt_bogus_"+randomHex(24), nil, mcpInitBody)
		statusCount[r.Status]++
		if r.Status == http.StatusTooManyRequests {
			rateLimited++
			if ra := strings.TrimSpace(r.Header.Get("Retry-After")); ra == "" {
				t.Fatalf("未认证限流 429 响应应包含 Retry-After 头: %s", r)
			} else if _, err := time.ParseDuration(ra + "s"); err != nil {
				t.Fatalf("Retry-After 应为秒数，实际 %q", ra)
			}
			expectError(t, r, http.StatusTooManyRequests, "RATE_LIMITED")
		}
	}
	if rateLimited == 0 {
		t.Fatalf("连续 %d 次无效 Token 请求应触发未认证限流 429，状态分布: %v", flood, statusCount)
	}
	t.Logf("未认证洪泛状态分布: %v", statusCount)

	// 鉴权失败审计按 IP 采样：60s 窗口内同 IP 只写 1 条 mcp.auth
	after := countAuditAction(t, admin, "source_type=mcp", "mcp.auth")
	added := after - before
	if added > 5 {
		t.Fatalf("未认证洪泛新增 mcp.auth 审计 %d 条，超过上界 5 条（应按 IP 采样）", added)
	}
	t.Logf("未认证洪泛新增 mcp.auth 审计 %d 条", added)

	// 审计内容不得包含 Token 片段
	raw := auditRawAll(t, admin)
	assertNoSecrets(t, "审计接口响应", raw, "avt_bogus_")
}

// ---------------------------------------------------------------------------
// AUD2-008：登录/登出/改密写认证事件审计
// ---------------------------------------------------------------------------

// TestAuthEventsAreAudited 验证登录（成功/失败）、登出、改密均留认证事件审计，
// 且摘要只含 IP 与结果，绝不包含密码。
func TestAuthEventsAreAudited(t *testing.T) {
	srv := startServer(t, serverOpts{InitialAdminPassword: testAdminPassword})
	c := newClient(t, srv.BaseURL, true)

	// 登录失败 → auth.login / status=error
	expectError(t, c.login("WrongAdminPass1!"), http.StatusUnauthorized, "UNAUTHORIZED")
	// 登录成功 → auth.login / status=ok
	c.mustLogin(testAdminPassword)

	assertAuditAction(t, c, "auth.login", "ok")
	assertAuditAction(t, c, "auth.login", "error")

	// 改密 → auth.password_change / status=ok
	c.put("/api/v1/auth/password", map[string]any{
		"old_password": testAdminPassword,
		"new_password": testAdminPassword2,
	}).expect(t, 200)
	assertAuditAction(t, c, "auth.password_change", "ok")

	// 登出 → auth.logout / status=ok
	c.post("/api/v1/auth/logout", nil).expect(t, 200)

	// 改密后旧会话失效，用新密码重新登录后再查审计
	c2 := newClient(t, srv.BaseURL, true)
	c2.mustLogin(testAdminPassword2)
	assertAuditAction(t, c2, "auth.logout", "ok")

	// 认证事件审计摘要不得包含密码及其长度特征
	rows := fetchAllAudit(t, c2, "action=auth.login&page_size=100")
	rows = append(rows, fetchAllAudit(t, c2, "action=auth.logout&page_size=100")...)
	rows = append(rows, fetchAllAudit(t, c2, "action=auth.password_change&page_size=100")...)
	rows = append(rows, fetchAllAudit(t, c2, "action=auth.setup&page_size=100")...)
	if len(rows) == 0 {
		t.Fatal("认证事件审计为空")
	}
	for _, l := range rows {
		for _, secret := range []string{testAdminPassword, testAdminPassword2, "WrongAdminPass1!"} {
			if strings.Contains(l.Summary, secret) {
				t.Fatalf("认证事件审计摘要泄露密码: %+v", l)
			}
		}
		if !strings.Contains(l.Summary, "ip=") || !strings.Contains(l.Summary, "result=") {
			t.Fatalf("认证事件审计摘要应只含 IP 与结果: %+v", l)
		}
	}
}

// ---------------------------------------------------------------------------
// AUD2-006：429 响应必须带 Retry-After
// ---------------------------------------------------------------------------

// TestRateLimitedHasRetryAfter 验证登录失败达阈值后返回 429 且带 Retry-After 头。
func TestRateLimitedHasRetryAfter(t *testing.T) {
	srv := startServer(t, serverOpts{InitialAdminPassword: testAdminPassword})
	c := newClient(t, srv.BaseURL, true)

	// 连续 5 次密码错误
	for i := 0; i < 5; i++ {
		expectError(t, c.login("WrongAdminPass1!"), http.StatusUnauthorized, "UNAUTHORIZED")
	}
	// 第 6 次（即使密码正确）被限速 → 429 + Retry-After
	r := c.login(testAdminPassword)
	expectError(t, r, http.StatusTooManyRequests, "RATE_LIMITED")
	ra := strings.TrimSpace(r.Header.Get("Retry-After"))
	if ra == "" {
		t.Fatalf("429 响应应包含 Retry-After 头: %s", r)
	}
	if _, err := time.ParseDuration(ra + "s"); err != nil {
		t.Fatalf("Retry-After 应为秒数，实际 %q", ra)
	}
}

// ---------------------------------------------------------------------------
// AUD2-003：Origin 同源校验必须比较 scheme
// ---------------------------------------------------------------------------

// TestOriginSchemeMismatchRejected 验证向 http 服务发送 Origin: https://<host> 的写请求被拒（403）。
func TestOriginSchemeMismatchRejected(t *testing.T) {
	srv := startServer(t, serverOpts{InitialAdminPassword: testAdminPassword})
	c := newClient(t, srv.BaseURL, true)
	c.mustLogin(testAdminPassword)

	name := "origin-scheme-" + randSuffix()
	// 同 host 不同 scheme → 403
	r := c.doH("POST", "/api/v1/services", map[string]any{"name": name},
		map[string]string{"Origin": "https://" + srv.Host})
	expectError(t, r, http.StatusForbidden, "FORBIDDEN")
	if !strings.Contains(r.text(), "协议") {
		t.Fatalf("应因 Origin 协议不一致被拒: %s", r)
	}
	// 同源（http + 同 host）→ 放行
	c.doH("POST", "/api/v1/services", map[string]any{"name": name},
		map[string]string{"Origin": srv.BaseURL}).expect(t, http.StatusCreated)
}

// ---------------------------------------------------------------------------
// 辅助函数
// ---------------------------------------------------------------------------

// countAuditAction 统计满足筛选条件的指定动作审计行数。
func countAuditAction(t *testing.T, c *apiClient, query, action string) int {
	t.Helper()
	rows := fetchAllAudit(t, c, query)
	n := 0
	for _, l := range rows {
		if l.Action == action {
			n++
		}
	}
	return n
}

// assertAuditAction 断言存在指定动作与状态的审计行。
func assertAuditAction(t *testing.T, c *apiClient, action, status string) {
	t.Helper()
	rows := fetchAllAudit(t, c, "action="+action+"&page_size=100")
	for _, l := range rows {
		if l.Action == action && l.Status == status {
			return
		}
	}
	var got []string
	for _, l := range rows {
		got = append(got, fmt.Sprintf("%s/%s", l.Action, l.Status))
	}
	t.Fatalf("缺少 %s 审计（status=%s），现有: %v", action, status, got)
}

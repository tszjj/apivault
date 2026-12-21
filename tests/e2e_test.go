package tests

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"apivault/internal/model"
)

// TestSetupFlow 验证一次性 setup token 初始化流程（独立进程、未设置初始密码）。
func TestSetupFlow(t *testing.T) {
	srv := startServer(t, serverOpts{})
	c := newClient(t, srv.BaseURL, true)

	var st authStatusResp
	c.get("/api/v1/auth/status").expect(t, 200).decode(t, &st)
	if st.SetupComplete {
		t.Fatalf("全新实例不应已完成初始化")
	}

	// 启动日志应输出一次性 setup_token
	m := srv.waitLogPattern(t, regexp.MustCompile(`setup_token["']?\s*[=:]\s*["']?([^\s"',}]+)`), 10*time.Second)
	setupToken := m[1]
	if len(setupToken) < 8 || strings.Contains(setupToken, "*") {
		t.Fatalf("日志中的 setup_token 疑似被打码或过短: %q", setupToken)
	}

	// token 错误 → 403
	expectError(t, c.post("/api/v1/auth/setup", map[string]any{"setup_token": "wrong-token-" + randSuffix(), "password": testAdminPassword}), 403, "FORBIDDEN")
	// token 为空 → 403
	expectError(t, c.post("/api/v1/auth/setup", map[string]any{"setup_token": "", "password": testAdminPassword}), 403, "FORBIDDEN")
	// 密码策略不满足 → 400
	for _, weak := range []string{"", "short1a", "allletterspassword", "1234567890123"} {
		expectError(t, c.post("/api/v1/auth/setup", map[string]any{"setup_token": setupToken, "password": weak}), 400, "VALIDATION_ERROR")
	}
	// 失败的尝试不应完成初始化
	c.get("/api/v1/auth/status").expect(t, 200).decode(t, &st)
	if st.SetupComplete {
		t.Fatalf("失败的 setup 尝试不应完成初始化")
	}

	// 正确初始化
	r := c.post("/api/v1/auth/setup", map[string]any{"setup_token": setupToken, "password": testAdminPassword})
	r.expect(t, 200)
	var ok okResp
	r.decode(t, &ok)
	if !ok.OK {
		t.Fatalf("setup 成功响应应为 {\"ok\":true}: %s", r)
	}

	// 重复 setup → 410
	expectError(t, c.post("/api/v1/auth/setup", map[string]any{"setup_token": setupToken, "password": testAdminPassword2}), 410, "GONE")
	// 即使 token 错误、已初始化后也应 410
	expectError(t, c.post("/api/v1/auth/setup", map[string]any{"setup_token": "any", "password": testAdminPassword2}), 410, "GONE")

	c.get("/api/v1/auth/status").expect(t, 200).decode(t, &st)
	if !st.SetupComplete {
		t.Fatalf("setup 完成后 setup_complete 应为 true")
	}

	// 初始化后可用新密码登录
	c.mustLogin(testAdminPassword)
	c.get("/api/v1/auth/me").expect(t, 200)

	// 日志不得包含管理员密码明文与主密钥
	logText := srv.LogText()
	assertNoSecrets(t, "服务日志", logText, testAdminPassword, testAdminPassword2, srv.MasterKey)
}

// TestAuthSessionCSRF 验证登录、会话、CSRF、改密与登出。
func TestAuthSessionCSRF(t *testing.T) {
	srv := startServer(t, serverOpts{InitialAdminPassword: testAdminPassword})
	anon := newClient(t, srv.BaseURL, true)

	// 未认证访问受保护接口 → 401
	expectError(t, anon.get("/api/v1/auth/me"), 401, "UNAUTHORIZED")
	expectError(t, anon.get("/api/v1/services"), 401, "UNAUTHORIZED")
	expectError(t, anon.get("/api/v1/tokens"), 401, "UNAUTHORIZED")
	expectError(t, anon.get("/api/v1/audit"), 401, "UNAUTHORIZED")
	expectError(t, anon.get("/api/v1/settings"), 401, "UNAUTHORIZED")
	// 伪造 sid → 401
	forged := newClient(t, srv.BaseURL, true)
	setRawCookie(t, forged, "sid", "forged-session-"+randomHex(16))
	expectError(t, forged.get("/api/v1/services"), 401, "UNAUTHORIZED")

	// 初始状态
	var st authStatusResp
	anon.get("/api/v1/auth/status").expect(t, 200).decode(t, &st)
	if !st.SetupComplete {
		t.Fatalf("使用 APIVAULT_ADMIN_INITIAL_PASSWORD 启动后 setup_complete 应为 true")
	}

	// 错误密码 → 401
	expectError(t, anon.login("WrongPassw0rd-XYZ"), 401, "UNAUTHORIZED")

	// 正确登录
	c := newClient(t, srv.BaseURL, true)
	r := c.mustLogin(testAdminPassword)
	var ok okResp
	r.decode(t, &ok)
	if !ok.OK {
		t.Fatalf("登录响应 ok 应为 true: %s", r)
	}
	exp := mustRFC3339(t, "expires_at", ok.ExpiresAt)
	if exp.Before(time.Now().Add(11*time.Hour)) || exp.After(time.Now().Add(13*time.Hour)) {
		t.Fatalf("expires_at 应在约 12 小时后，实际 %s", ok.ExpiresAt)
	}
	setCookie := strings.Join(r.Header.Values("Set-Cookie"), "\n")
	lowerCookie := strings.ToLower(setCookie)
	for _, want := range []string{"sid=", "httponly", "samesite=strict", "path=/", "max-age=43200"} {
		if !strings.Contains(lowerCookie, want) {
			t.Fatalf("登录 Set-Cookie 缺少属性 %q: %s", want, setCookie)
		}
	}
	if strings.Contains(lowerCookie, "secure") {
		t.Fatalf("APIVAULT_COOKIE_SECURE=false 时 Set-Cookie 不应包含 Secure: %s", setCookie)
	}
	sid1 := cookieValue(t, c, "sid")
	if len(sid1) < 32 {
		t.Fatalf("sid Cookie 值熵过低（长度 %d）", len(sid1))
	}

	// me
	var me struct {
		Authenticated bool `json:"authenticated"`
	}
	c.get("/api/v1/auth/me").expect(t, 200).decode(t, &me)
	if !me.Authenticated {
		t.Fatalf("登录后 /auth/me 应返回 authenticated=true")
	}

	// ---- CSRF ----
	noCSRF := c.withCSRF(false)
	csrfName := "CSRF-Test-QA-" + randSuffix()
	expectError(t, noCSRF.post("/api/v1/services", map[string]any{"name": csrfName}), 403, "FORBIDDEN")
	// 确认未创建
	var lr listResp[model.Service]
	c.get("/api/v1/services?q="+queryEscape(csrfName)).expect(t, 200).decode(t, &lr)
	if lr.Total != 0 {
		t.Fatalf("缺少 CSRF 头的请求不应产生数据，实际 total=%d", lr.Total)
	}
	// 带 X-Requested-With 但 Origin 非同源 → 403
	expectError(t, c.doH("POST", "/api/v1/services", map[string]any{"name": csrfName}, map[string]string{"Origin": "http://evil.example"}), 403, "FORBIDDEN")
	// X-Requested-With 值必须精确等于 XMLHttpRequest
	expectError(t, c.doH("POST", "/api/v1/services", map[string]any{"name": csrfName}, map[string]string{"X-Requested-With": "fetch"}), 403, "FORBIDDEN")
	expectError(t, c.doH("POST", "/api/v1/services", map[string]any{"name": csrfName}, map[string]string{"X-Requested-With": "XMLHttpRequest2"}), 403, "FORBIDDEN")
	// 带 X-Requested-With 且 Origin 同源 → 201
	r = c.doH("POST", "/api/v1/services", map[string]any{"name": csrfName}, map[string]string{"Origin": srv.BaseURL})
	r.expect(t, 201)
	var csrfSvc model.Service
	r.decode(t, &csrfSvc)
	// DELETE 缺少 CSRF 头 → 403 且数据仍在
	expectError(t, noCSRF.delete(fmt.Sprintf("/api/v1/services/%d", csrfSvc.ID)), 403, "FORBIDDEN")
	getServiceDetail(t, c, csrfSvc.ID)
	// GET 不要求 CSRF 头
	noCSRF.get("/api/v1/services").expect(t, 200)

	// ---- 多会话与改密 ----
	c2 := newClient(t, srv.BaseURL, true)
	c2.mustLogin(testAdminPassword)
	sid2 := cookieValue(t, c2, "sid")
	c2.get("/api/v1/auth/me").expect(t, 200)

	// 旧密码错误 → 400 或 401（不得成功）
	r = c.put("/api/v1/auth/password", map[string]any{"old_password": "WrongOldPassw0rd", "new_password": testAdminPassword2})
	if r.Status != 400 && r.Status != 401 {
		t.Fatalf("旧密码错误时改密应返回 400/401，实际 %s", r)
	}
	// 新密码不满足策略 → 400
	expectError(t, c.put("/api/v1/auth/password", map[string]any{"old_password": testAdminPassword, "new_password": "weak"}), 400, "VALIDATION_ERROR")
	// 正确改密
	c.put("/api/v1/auth/password", map[string]any{"old_password": testAdminPassword, "new_password": testAdminPassword2}).expect(t, 200)

	// 当前会话保留，其他会话失效
	c.get("/api/v1/auth/me").expect(t, 200)
	expectError(t, c2.get("/api/v1/auth/me"), 401, "UNAUTHORIZED")
	// 被挤下线的旧 Cookie 重放仍 401
	replay2 := newClient(t, srv.BaseURL, true)
	setRawCookie(t, replay2, "sid", sid2)
	expectError(t, replay2.get("/api/v1/auth/me"), 401, "UNAUTHORIZED")

	// 旧密码失效、新密码可登录
	expectError(t, anon.login(testAdminPassword), 401, "UNAUTHORIZED")
	c3 := newClient(t, srv.BaseURL, true)
	c3.mustLogin(testAdminPassword2)

	// ---- 登出 ----
	sid3 := cookieValue(t, c3, "sid")
	r = c3.post("/api/v1/auth/logout", nil)
	r.expect(t, 200)
	var okOut okResp
	r.decode(t, &okOut)
	if !okOut.OK {
		t.Fatalf("登出响应 ok 应为 true: %s", r)
	}
	sc := strings.ToLower(strings.Join(r.Header.Values("Set-Cookie"), "\n"))
	if !strings.Contains(sc, "max-age=0") {
		t.Fatalf("登出响应应清除 sid Cookie（Max-Age=0）: %s", sc)
	}
	expectError(t, c3.get("/api/v1/auth/me"), 401, "UNAUTHORIZED")
	// 登出后的旧 Cookie 重放 → 401
	replay3 := newClient(t, srv.BaseURL, true)
	setRawCookie(t, replay3, "sid", sid3)
	expectError(t, replay3.get("/api/v1/auth/me"), 401, "UNAUTHORIZED")

	// ---- CookieSecure 配置生效 ----
	srvSecure := startServer(t, serverOpts{InitialAdminPassword: testAdminPassword, CookieSecure: true})
	cs := newClient(t, srvSecure.BaseURL, true)
	r = cs.mustLogin(testAdminPassword)
	if !strings.Contains(strings.ToLower(strings.Join(r.Header.Values("Set-Cookie"), "\n")), "secure") {
		t.Fatalf("APIVAULT_COOKIE_SECURE=true 时 Set-Cookie 应包含 Secure: %s", strings.Join(r.Header.Values("Set-Cookie"), "\n"))
	}
}

// TestLoginRateLimit 验证登录失败限速：同一 IP 15 分钟内失败 5 次后返回 429，成功登录清零计数。
func TestLoginRateLimit(t *testing.T) {
	srv := startServer(t, serverOpts{InitialAdminPassword: testAdminPassword})
	c := newClient(t, srv.BaseURL, true)

	// 失败 4 次后成功登录 → 计数清零；再来 4 次失败后仍可成功登录
	for round := 1; round <= 2; round++ {
		for i := 0; i < 4; i++ {
			expectError(t, c.login(fmt.Sprintf("WrongPassw0rd-r%d-%d", round, i)), 401, "UNAUTHORIZED")
		}
		c.mustLogin(testAdminPassword)
	}

	for i := 0; i < 5; i++ {
		expectError(t, c.login(fmt.Sprintf("WrongPassw0rd-%d-xyz", i)), 401, "UNAUTHORIZED")
	}
	// 第 6 次即使密码正确也 429
	expectError(t, c.login(testAdminPassword), 429, "RATE_LIMITED")
	// 继续错误密码同样 429
	expectError(t, c.login("WrongPassw0rd-again"), 429, "RATE_LIMITED")
	// 会话接口不受登录限速影响
	c.get("/api/v1/auth/status").expect(t, 200)
}

// TestLoginRateLimitTrustProxy 验证 APIVAULT_TRUST_PROXY=true 时按 X-Forwarded-For 第一个值识别客户端 IP。
func TestLoginRateLimitTrustProxy(t *testing.T) {
	srv := startServer(t, serverOpts{InitialAdminPassword: testAdminPassword, TrustProxy: true})
	c := newClient(t, srv.BaseURL, true)

	ipA := map[string]string{"X-Forwarded-For": "203.0.113.10, 10.0.0.1"}
	ipB := map[string]string{"X-Forwarded-For": "198.51.100.20"}

	// IP A 连续失败 5 次 → 429
	for i := 0; i < 5; i++ {
		expectError(t, c.doH("POST", "/api/v1/auth/login", map[string]any{"password": fmt.Sprintf("WrongProxy-%d-abc", i)}, ipA), 401, "UNAUTHORIZED")
	}
	expectError(t, c.doH("POST", "/api/v1/auth/login", map[string]any{"password": testAdminPassword}, ipA), 429, "RATE_LIMITED")
	// 另一个 IP 不受影响，可正常登录
	c.doH("POST", "/api/v1/auth/login", map[string]any{"password": testAdminPassword}, ipB).expect(t, 200)

	// 未信任代理（默认 APIVAULT_TRUST_PROXY=false）时 X-Forwarded-For 不得用于绕过限速
	srvNoTrust := startServer(t, serverOpts{InitialAdminPassword: testAdminPassword})
	c2 := newClient(t, srvNoTrust.BaseURL, true)
	for i := 0; i < 5; i++ {
		r := c2.doH("POST", "/api/v1/auth/login", map[string]any{"password": fmt.Sprintf("WrongNoTrust-%d", i)}, map[string]string{"X-Forwarded-For": fmt.Sprintf("198.51.100.%d", i+1)})
		expectError(t, r, 401, "UNAUTHORIZED")
	}
	expectError(t, c2.doH("POST", "/api/v1/auth/login", map[string]any{"password": testAdminPassword}, map[string]string{"X-Forwarded-For": "203.0.113.99"}), 429, "RATE_LIMITED")
}

// TestServicesCRUD 验证服务资产增删改查、唯一冲突、筛选、分页与排序。
func TestServicesCRUD(t *testing.T) {
	_, c := newAdminTestServer(t)
	suffix := randSuffix()
	svcName := "支付中心-QA-" + suffix
	svc2Name := "订单服务-QA-" + suffix

	// 创建：标签 trim + 去重 + 保持顺序
	r := c.post("/api/v1/services", map[string]any{
		"name":        svcName,
		"website":     "https://pay.example.com",
		"console_url": "https://console.pay.example.com",
		"docs_url":    "https://docs.pay.example.com",
		"notes":       "核心支付服务",
		"tags":        []string{"支付", " 核心 ", "支付"},
	})
	r.expect(t, 201)
	var svc model.Service
	r.decode(t, &svc)
	if svc.ID <= 0 {
		t.Fatalf("创建服务返回 id 非法: %s", r)
	}
	if svc.Name != svcName {
		t.Fatalf("服务名应为 %q，实际 %q", svcName, svc.Name)
	}
	if svc.Website != "https://pay.example.com" || svc.ConsoleURL != "https://console.pay.example.com" || svc.DocsURL != "https://docs.pay.example.com" {
		t.Fatalf("URL 字段未正确保存: %+v", svc)
	}
	if len(svc.Tags) != 2 || svc.Tags[0] != "支付" || svc.Tags[1] != "核心" {
		t.Fatalf("标签应 trim、去重并保持顺序为 [支付 核心]，实际 %v", svc.Tags)
	}
	if svc.EndpointCount != 0 || svc.CredentialCount != 0 || svc.Expiring {
		t.Fatalf("新建服务计数/到期标记应为零值: %+v", svc)
	}
	mustRFC3339(t, "created_at", svc.CreatedAt)
	mustRFC3339(t, "updated_at", svc.UpdatedAt)

	// 唯一冲突：同名 / 大小写 / 首尾空白
	for _, dup := range []string{svcName, strings.ToUpper(svcName), "  " + svcName + "  "} {
		expectError(t, c.post("/api/v1/services", map[string]any{"name": dup}), 409, "CONFLICT")
	}

	// 空标签应返回 [] 而非 null
	r = c.post("/api/v1/services", map[string]any{"name": "无标签-QA-" + suffix})
	r.expect(t, 201)
	if !strings.Contains(string(r.Body), `"tags":[]`) {
		t.Fatalf("空标签应序列化为 []，实际: %s", r)
	}

	// 详情
	detail := getServiceDetail(t, c, svc.ID)
	if detail.Name != svcName || len(detail.Endpoints) != 0 || len(detail.Credentials) != 0 || detail.EndpointCount != 0 {
		t.Fatalf("服务详情不符: %+v", detail)
	}

	// 第二个服务
	svc2 := createTestService(t, c, svc2Name, map[string]any{
		"website":  "https://order.example.com",
		"docs_url": "https://docs.order.example.com",
		"notes":    "订单处理",
		"tags":     []string{"订单", "核心"},
	})
	// 各加一个端点，用于 q 匹配端点名/URL
	c.createEndpoint(svc.ID, map[string]any{"name": "退款接口-" + suffix, "method": "GET", "url": "/v1/refunds/" + suffix})
	c.createEndpoint(svc2.ID, map[string]any{"name": "创建订单-" + suffix, "method": "POST", "url": "https://api.order.example.com/v1/orders"})

	// 等待跨秒，保证 svc 的 updated_at 严格晚于 svc2，用于验证排序 updated_at DESC
	time.Sleep(1100 * time.Millisecond)

	// 更新：标签整体替换
	r = c.put(fmt.Sprintf("/api/v1/services/%d", svc.ID), map[string]any{
		"name":        svcName,
		"website":     "https://pay2.example.com",
		"console_url": "https://console.pay.example.com",
		"docs_url":    "https://docs.pay.example.com",
		"notes":       "支付与结算",
		"tags":        []string{"结算", "核心"},
	})
	r.expect(t, 200)
	var updated model.Service
	r.decode(t, &updated)
	if updated.Website != "https://pay2.example.com" || updated.Notes != "支付与结算" {
		t.Fatalf("更新字段未生效: %+v", updated)
	}
	if len(updated.Tags) != 2 || updated.Tags[0] != "结算" || updated.Tags[1] != "核心" {
		t.Fatalf("更新后标签应整体替换为 [结算 核心]，实际 %v", updated.Tags)
	}
	if updated.UpdatedAt < svc.UpdatedAt {
		t.Fatalf("updated_at 不应早于旧值: %s -> %s", svc.UpdatedAt, updated.UpdatedAt)
	}
	detail = getServiceDetail(t, c, svc.ID)
	if detail.EndpointCount != 1 || len(detail.Endpoints) != 1 {
		t.Fatalf("更新后详情应包含 1 个端点: %+v", detail)
	}
	// 更新为与其他服务重名 → 409；字段非法 → 400
	expectError(t, c.put(fmt.Sprintf("/api/v1/services/%d", svc2.ID), map[string]any{"name": svcName}), 409, "CONFLICT")
	expectError(t, c.put(fmt.Sprintf("/api/v1/services/%d", svc2.ID), map[string]any{"name": "  "}), 400, "VALIDATION_ERROR")
	expectError(t, c.put(fmt.Sprintf("/api/v1/services/%d", svc2.ID), map[string]any{"name": svc2Name, "website": "ftp://bad"}), 400, "VALIDATION_ERROR")

	// 列表：默认分页 + 排序 (updated_at DESC, id DESC)
	r = c.get("/api/v1/services")
	r.expect(t, 200)
	var lr listResp[model.Service]
	r.decode(t, &lr)
	if lr.Page != 1 || lr.PageSize != 20 {
		t.Fatalf("默认分页应为 page=1,page_size=20，实际 page=%d page_size=%d", lr.Page, lr.PageSize)
	}
	if lr.Total < 2 || len(lr.Items) < 2 {
		t.Fatalf("列表应至少包含 2 个服务: total=%d len=%d", lr.Total, len(lr.Items))
	}
	for i := 1; i < len(lr.Items); i++ {
		prev, cur := lr.Items[i-1], lr.Items[i]
		if prev.UpdatedAt < cur.UpdatedAt || (prev.UpdatedAt == cur.UpdatedAt && prev.ID <= cur.ID) {
			t.Fatalf("列表排序不符合 updated_at DESC, id DESC：第 %d 项 %+v 在第 %d 项 %+v 之前", i-1, prev, i, cur)
		}
	}
	if lr.Items[0].ID != svc.ID {
		t.Fatalf("最近更新的服务 %d 应排在首位，实际首位为 %d（%s）", svc.ID, lr.Items[0].ID, lr.Items[0].Name)
	}
	for _, it := range lr.Items {
		if it.Tags == nil {
			t.Fatalf("列表项 tags 不应为 null: %+v", it)
		}
	}
	if lr.Items[0].EndpointCount != 1 {
		t.Fatalf("列表项 endpoint_count 应为 1，实际 %d", lr.Items[0].EndpointCount)
	}

	// 关键词筛选
	filterCases := []struct {
		label string
		q     string
		want  int64
	}{
		{"按服务名", "支付中心-QA-" + suffix, svc.ID},
		{"按 notes", "订单处理", svc2.ID},
		{"按 website（不区分大小写）", "ORDER.EXAMPLE", svc2.ID},
		{"按 docs_url", "docs.pay.example.com", svc.ID},
		{"按标签", "订单", svc2.ID},
		{"按端点名", "退款接口-" + suffix, svc.ID},
		{"按端点URL", "/v1/refunds/", svc.ID},
		{"无匹配", "不存在的关键词-" + randomHex(8), 0},
	}
	for _, fc := range filterCases {
		r := c.get("/api/v1/services?q=" + queryEscape(fc.q))
		r.expect(t, 200)
		var got listResp[model.Service]
		r.decode(t, &got)
		if fc.want == 0 {
			if got.Total != 0 || len(got.Items) != 0 {
				t.Fatalf("%s: q=%q 期望 0 条，实际 total=%d", fc.label, fc.q, got.Total)
			}
			continue
		}
		if got.Total != 1 || len(got.Items) != 1 || got.Items[0].ID != fc.want {
			t.Fatalf("%s: q=%q 期望仅命中服务 %d，实际 total=%d items=%v", fc.label, fc.q, fc.want, got.Total, serviceIDs(got.Items))
		}
	}

	// 标签筛选（精确匹配）
	r = c.get("/api/v1/services?tag=" + queryEscape("核心"))
	r.expect(t, 200)
	r.decode(t, &lr)
	if lr.Total != 2 {
		t.Fatalf("tag=核心 期望 2 条，实际 %d（%v）", lr.Total, serviceIDs(lr.Items))
	}
	r = c.get("/api/v1/services?tag=" + queryEscape("订单"))
	r.expect(t, 200)
	r.decode(t, &lr)
	if lr.Total != 1 || lr.Items[0].ID != svc2.ID {
		t.Fatalf("tag=订单 期望仅命中 svc2，实际 total=%d", lr.Total)
	}
	r = c.get("/api/v1/services?tag=" + queryEscape("核"))
	r.expect(t, 200)
	r.decode(t, &lr)
	if lr.Total != 0 {
		t.Fatalf("tag 应精确匹配，tag=核 期望 0 条，实际 %d", lr.Total)
	}
	r = c.get("/api/v1/services?q=" + queryEscape("支付") + "&tag=" + queryEscape("结算"))
	r.expect(t, 200)
	r.decode(t, &lr)
	if lr.Total != 1 || lr.Items[0].ID != svc.ID {
		t.Fatalf("q+tag 组合筛选应仅命中 svc，实际 total=%d", lr.Total)
	}

	// 分页：新增 5 个同前缀服务
	pagePrefix := "分页-QA-" + suffix + "-"
	for i := 1; i <= 5; i++ {
		createTestService(t, c, fmt.Sprintf("%s%d", pagePrefix, i), map[string]any{"tags": []string{"分页-" + suffix}})
	}
	seen := map[int64]bool{}
	wantCounts := map[int]int{1: 2, 2: 2, 3: 1, 4: 0}
	for page, wantLen := range wantCounts {
		r := c.get(fmt.Sprintf("/api/v1/services?q=%s&page=%d&page_size=2", queryEscape(pagePrefix), page))
		r.expect(t, 200)
		var got listResp[model.Service]
		r.decode(t, &got)
		if got.Total != 5 || got.Page != page || got.PageSize != 2 {
			t.Fatalf("分页 page=%d 元数据不符: total=%d page=%d page_size=%d", page, got.Total, got.Page, got.PageSize)
		}
		if len(got.Items) != wantLen {
			t.Fatalf("分页 page=%d 期望 %d 条，实际 %d 条", page, wantLen, len(got.Items))
		}
		for _, it := range got.Items {
			if seen[it.ID] {
				t.Fatalf("分页结果中服务 %d 重复出现", it.ID)
			}
			seen[it.ID] = true
		}
	}
	if len(seen) != 5 {
		t.Fatalf("分页应覆盖 5 个服务，实际 %d", len(seen))
	}
	// page_size=100 合法
	c.get("/api/v1/services?page_size=100").expect(t, 200)

	// 非法分页参数 → 400
	for _, qs := range []string{"page=0", "page=-1", "page=abc", "page_size=0", "page_size=101", "page_size=abc", "page=1&page_size=-5"} {
		expectError(t, c.get("/api/v1/services?"+qs), 400, "VALIDATION_ERROR")
	}

	// 边界值（按字符/rune 计数）：100 个中文字符的名称、20 个标签、50 字符的标签均允许
	r = c.post("/api/v1/services", map[string]any{"name": strings.Repeat("长", 100), "tags": manyTags(20)})
	r.expect(t, 201)
	r = c.post("/api/v1/services", map[string]any{"name": "标签边界-QA-" + suffix, "tags": []string{strings.Repeat("标", 50)}})
	r.expect(t, 201)

	// 校验规则
	invalid := []struct {
		label string
		body  map[string]any
	}{
		{"空名称", map[string]any{"name": "   "}},
		{"名称超 100 字符", map[string]any{"name": strings.Repeat("长", 101)}},
		{"website 非 http(s)", map[string]any{"name": "校验1-" + suffix, "website": "ftp://example.com"}},
		{"docs_url javascript 协议", map[string]any{"name": "校验2-" + suffix, "docs_url": "javascript:alert(1)"}},
		{"console_url 缺协议", map[string]any{"name": "校验3-" + suffix, "console_url": "pay.example.com"}},
		{"标签超过 20 个", map[string]any{"name": "校验4-" + suffix, "tags": manyTags(21)}},
		{"单个标签超 50 字符", map[string]any{"name": "校验5-" + suffix, "tags": []string{strings.Repeat("标", 51)}}},
	}
	for _, tc := range invalid {
		expectError(t, c.post("/api/v1/services", tc.body), 400, "VALIDATION_ERROR")
	}

	// 不存在 → 404
	expectError(t, c.get("/api/v1/services/999999"), 404, "NOT_FOUND")
	expectError(t, c.put("/api/v1/services/999999", map[string]any{"name": "不存在-" + suffix}), 404, "NOT_FOUND")
	expectError(t, c.delete("/api/v1/services/999999"), 404, "NOT_FOUND")
}

func serviceIDs(items []model.Service) []int64 {
	out := make([]int64, 0, len(items))
	for _, it := range items {
		out = append(out, it.ID)
	}
	return out
}

// TestEndpointsCRUD 验证端点增删改、方法规范化、URL 校验、幂等键冲突与详情排序。
func TestEndpointsCRUD(t *testing.T) {
	_, c := newAdminTestServer(t)
	suffix := randSuffix()
	svc := createTestService(t, c, "端点测试-QA-"+suffix, nil)

	// 创建：method 小写转大写、url 去空白
	r := c.post(fmt.Sprintf("/api/v1/services/%d/endpoints", svc.ID), map[string]any{
		"name":        "创建退款",
		"method":      "post",
		"url":         "  https://api.example.com/v1/refunds  ",
		"params_desc": "order_id",
		"notes":       "退款",
	})
	r.expect(t, 201)
	var ep model.Endpoint
	r.decode(t, &ep)
	if ep.ID <= 0 || ep.Method != "POST" || ep.URL != "https://api.example.com/v1/refunds" {
		t.Fatalf("端点创建结果不符合预期（method 转大写、url trim）: %+v", ep)
	}
	if ep.ServiceID != svc.ID {
		t.Fatalf("端点 service_id 应为 %d，实际 %d", svc.ID, ep.ServiceID)
	}
	mustRFC3339(t, "created_at", ep.CreatedAt)

	// method 为空默认 GET；相对路径 URL
	ep2 := c.createEndpoint(svc.ID, map[string]any{"name": "健康检查", "url": "/health"})
	if ep2.Method != "GET" || ep2.URL != "/health" {
		t.Fatalf("method 为空应默认 GET: %+v", ep2)
	}

	// 重复端点（method 大小写、url 带空白）→ 409
	expectError(t, c.post(fmt.Sprintf("/api/v1/services/%d/endpoints", svc.ID), map[string]any{
		"name": "重复端点", "method": "POST", "url": " https://api.example.com/v1/refunds ",
	}), 409, "CONFLICT")
	// 同 URL 不同方法 → 201
	ep3 := c.createEndpoint(svc.ID, map[string]any{"name": "PUT 退款", "method": "put", "url": "https://api.example.com/v1/refunds"})
	if ep3.Method != "PUT" {
		t.Fatalf("method 应规范化为 PUT: %+v", ep3)
	}
	// 另一服务相同 (method,url) 允许
	svcB := createTestService(t, c, "端点测试B-QA-"+suffix, nil)
	c.createEndpoint(svcB.ID, map[string]any{"name": "创建退款", "method": "POST", "url": "https://api.example.com/v1/refunds"})

	// 非法输入 → 400
	invalid := []struct {
		label string
		body  map[string]any
	}{
		{"method 非枚举 TRACE", map[string]any{"name": "x", "method": "TRACE", "url": "/x"}},
		{"method 非枚举 FETCH", map[string]any{"name": "x", "method": "FETCH", "url": "/x"}},
		{"url 非 http(s) 且不以 / 开头", map[string]any{"name": "x", "url": "api.example.com/v1"}},
		{"url ftp 协议", map[string]any{"name": "x", "url": "ftp://example.com/x"}},
		{"url 空白", map[string]any{"name": "x", "url": "   "}},
		{"url 超 2048 字符", map[string]any{"name": "x", "url": "/" + strings.Repeat("a", 2048)}},
		{"url 缺失", map[string]any{"name": "x"}},
		{"name 为空", map[string]any{"name": "  ", "url": "/x"}},
		{"name 超 100 字符", map[string]any{"name": strings.Repeat("端", 101), "url": "/x"}},
	}
	for _, tc := range invalid {
		expectError(t, c.post(fmt.Sprintf("/api/v1/services/%d/endpoints", svc.ID), tc.body), 400, "VALIDATION_ERROR")
	}

	// 服务不存在 / 非数字 id
	expectError(t, c.post("/api/v1/services/999999/endpoints", map[string]any{"name": "x", "url": "/x"}), 404, "NOT_FOUND")
	expectError(t, c.post("/api/v1/services/abc/endpoints", map[string]any{"name": "x", "url": "/x"}), 400, "VALIDATION_ERROR")

	// 更新
	r = c.put(fmt.Sprintf("/api/v1/endpoints/%d", ep.ID), map[string]any{
		"name": "创建退款v2", "method": "patch", "url": "/v1/refunds2", "params_desc": "order_id,amount", "notes": "更新",
	})
	r.expect(t, 200)
	var updated model.Endpoint
	r.decode(t, &updated)
	if updated.Name != "创建退款v2" || updated.Method != "PATCH" || updated.URL != "/v1/refunds2" || updated.Notes != "更新" || updated.ParamsDesc != "order_id,amount" {
		t.Fatalf("端点更新未生效: %+v", updated)
	}
	// 更新为与 ep2 冲突的 (GET, /health) → 409
	expectError(t, c.put(fmt.Sprintf("/api/v1/endpoints/%d", ep.ID), map[string]any{"name": "冲突", "method": "GET", "url": "/health"}), 409, "CONFLICT")
	// 更新校验失败 → 400
	expectError(t, c.put(fmt.Sprintf("/api/v1/endpoints/%d", ep.ID), map[string]any{"name": "x", "method": "TRACE", "url": "/x"}), 400, "VALIDATION_ERROR")
	// 更新不存在 / 非数字 id
	expectError(t, c.put("/api/v1/endpoints/999999", map[string]any{"name": "x", "method": "GET", "url": "/x"}), 404, "NOT_FOUND")
	expectError(t, c.put("/api/v1/endpoints/xyz", map[string]any{"name": "x", "method": "GET", "url": "/x"}), 400, "VALIDATION_ERROR")

	// 详情：端点按 id 升序，计数正确
	detail := getServiceDetail(t, c, svc.ID)
	if detail.EndpointCount != 3 || len(detail.Endpoints) != 3 {
		t.Fatalf("服务详情应含 3 个端点，实际 endpoint_count=%d len=%d", detail.EndpointCount, len(detail.Endpoints))
	}
	for i := 1; i < len(detail.Endpoints); i++ {
		if detail.Endpoints[i-1].ID >= detail.Endpoints[i].ID {
			t.Fatalf("详情端点应按 id 升序: %d 在 %d 之前", detail.Endpoints[i-1].ID, detail.Endpoints[i].ID)
		}
	}

	// 删除
	r = c.delete(fmt.Sprintf("/api/v1/endpoints/%d", ep.ID))
	r.expect(t, 200)
	var ok okResp
	r.decode(t, &ok)
	if !ok.OK {
		t.Fatalf("删除端点响应 ok 应为 true: %s", r)
	}
	expectError(t, c.delete(fmt.Sprintf("/api/v1/endpoints/%d", ep.ID)), 404, "NOT_FOUND")
	expectError(t, c.delete("/api/v1/endpoints/abc"), 400, "VALIDATION_ERROR")
	detail = getServiceDetail(t, c, svc.ID)
	if detail.EndpointCount != 2 || len(detail.Endpoints) != 2 {
		t.Fatalf("删除后应剩 2 个端点，实际 %d", detail.EndpointCount)
	}
}

// TestCredentialsCRUD 验证凭据增删改、双值脱敏、reveal、no-store、到期判断与审计脱敏。
func TestCredentialsCRUD(t *testing.T) {
	_, c := newAdminTestServer(t)
	suffix := randSuffix()
	svc := createTestService(t, c, "凭据测试-QA-"+suffix, nil)
	credURL := func(serviceID int64) string {
		return fmt.Sprintf("/api/v1/services/%d/credentials", serviceID)
	}

	id1 := "qa-secret-id-" + randomHex(12)
	secret := "qa-secret-key-" + randomHex(12)
	// 创建 key 凭据：第一值 SecretId，第二值 API Key
	r := c.post(credURL(svc.ID), map[string]any{
		"type": "key", "name": "Stripe Secret Key", "secret": id1, "secret2": secret, "expires_at": nil, "notes": "测试凭据",
	})
	r.expect(t, 201)
	if strings.Contains(string(r.Body), secret) || strings.Contains(string(r.Body), id1) {
		t.Fatalf("创建凭据响应不应包含明文: %s", r)
	}
	if strings.Contains(string(r.Body), "ciphertext") || strings.Contains(string(r.Body), "nonce") {
		t.Fatalf("凭据响应不应包含密文/nonce 字段: %s", r)
	}
	var cred model.Credential
	r.decode(t, &cred)
	if cred.ID <= 0 || cred.Type != "key" || cred.Name != "Stripe Secret Key" {
		t.Fatalf("创建凭据结果不符: %+v", cred)
	}
	if cred.Masked != maskSecret(id1) || cred.Masked2 != maskSecret(secret) {
		t.Fatalf("双值脱敏应为 %q / %q，实际 %q / %q", maskSecret(id1), maskSecret(secret), cred.Masked, cred.Masked2)
	}
	if cred.Value != "" || cred.Value2 != "" {
		t.Fatalf("管理接口不应返回凭据明文")
	}
	if cred.ExpiresAt != nil || cred.Expiring {
		t.Fatalf("未设置到期日的凭据 expires_at 应为 null 且 expiring=false: %+v", cred)
	}
	mustRFC3339(t, "created_at", cred.CreatedAt)

	// 脱敏规则：<=8 返回 ****，9 返回 前3+****+后4；bearer 只显示第二值
	short := "12345678"
	mid := "ABCDEFGHI"
	credShort := c.createCredential(svc.ID, map[string]any{"type": "bearer", "name": "短凭据", "secret2": short})
	if credShort.Masked != "" || credShort.Masked2 != "****" {
		t.Fatalf("bearer 脱敏异常: %+v", credShort)
	}
	credMid := c.createCredential(svc.ID, map[string]any{"type": "basic", "name": "中凭据", "secret": "user", "secret2": mid})
	if credMid.Masked2 != "ABC****FGHI" {
		t.Fatalf("长度 9 的第二值脱敏应为 ABC****FGHI，实际 %q", credMid.Masked2)
	}

	// 到期判断：3 天后到期 → Expiring；60 天后 → 不 Expiring
	soon := time.Now().UTC().Add(3 * 24 * time.Hour).Format(time.RFC3339)
	far := time.Now().UTC().Add(60 * 24 * time.Hour).Format(time.RFC3339)
	credSoon := c.createCredential(svc.ID, map[string]any{"type": "key", "name": "三天到期", "secret": "qa-id-soon", "secret2": "qa-secret-soon-" + randomHex(8), "expires_at": soon})
	if credSoon.ExpiresAt == nil || *credSoon.ExpiresAt != soon || !credSoon.Expiring {
		t.Fatalf("3 天后到期的凭据应 expiring=true 且 expires_at 一致: %+v", credSoon)
	}
	credFar := c.createCredential(svc.ID, map[string]any{"type": "key", "name": "远期到期", "secret": "qa-id-far", "secret2": "qa-secret-far-" + randomHex(8), "expires_at": far})
	if credFar.ExpiresAt == nil || *credFar.ExpiresAt != far || credFar.Expiring {
		t.Fatalf("60 天后到期的凭据应 expiring=false: %+v", credFar)
	}

	// 校验规则
	now := time.Now().UTC()
	invalid := []struct {
		label string
		body  map[string]any
	}{
		{"type 非枚举", map[string]any{"type": "oauth", "name": "x", "secret": "qa-id", "secret2": "qa-secret-123456"}},
		{"name 为空", map[string]any{"type": "key", "name": "  ", "secret": "qa-id", "secret2": "qa-secret-123456"}},
		{"name 超 100 字符", map[string]any{"type": "key", "name": strings.Repeat("凭", 101), "secret": "qa-id", "secret2": "qa-secret-123456"}},
		{"secret2 为空", map[string]any{"type": "key", "name": "x", "secret": "qa-id"}},
		{"secret 超 8 KiB", map[string]any{"type": "key", "name": "x", "secret": strings.Repeat("s", 8193), "secret2": "qa-secret-123456"}},
		{"secret2 超 8 KiB", map[string]any{"type": "key", "name": "x", "secret": "qa-id", "secret2": strings.Repeat("s", 8193)}},
		{"expires_at 非法格式", map[string]any{"type": "key", "name": "x", "secret": "qa-id", "secret2": "qa-secret-123456", "expires_at": "not-a-time"}},
		{"expires_at 已过期", map[string]any{"type": "key", "name": "x", "secret": "qa-id", "secret2": "qa-secret-123456", "expires_at": now.Add(-1 * time.Hour).Format(time.RFC3339)}},
	}
	for _, tc := range invalid {
		expectError(t, c.post(credURL(svc.ID), tc.body), 400, "VALIDATION_ERROR")
	}
	// secret2 恰好 8 KiB 允许
	maxSecret := "qa-secret-max-" + strings.Repeat("m", 8192-len("qa-secret-max-"))
	credMax := c.createCredential(svc.ID, map[string]any{"type": "key", "name": "最大长度", "secret": "qa-id-max", "secret2": maxSecret})
	if credMax.ID <= 0 || len(maxSecret) != 8192 {
		t.Fatalf("测试数据构造错误: id=%d len=%d", credMax.ID, len(maxSecret))
	}
	// 创建到不存在的服务 → 404；非数字 id → 400
	expectError(t, c.post(credURL(999999), map[string]any{"type": "key", "name": "x", "secret": "qa-id", "secret2": "qa-secret-123456"}), 404, "NOT_FOUND")
	expectError(t, c.post("/api/v1/services/abc/credentials", map[string]any{"type": "key", "name": "x", "secret": "qa-id", "secret2": "qa-secret-123456"}), 400, "VALIDATION_ERROR")

	// 服务详情：脱敏、无明文、计数与到期标记
	r = c.get(fmt.Sprintf("/api/v1/services/%d", svc.ID))
	r.expect(t, 200)
	assertNoSecrets(t, "服务详情响应", r.text(), id1, secret, maxSecret)
	if strings.Contains(r.text(), "ciphertext") || strings.Contains(r.text(), "nonce") {
		t.Fatalf("服务详情不应包含 ciphertext/nonce: %s", r)
	}
	var detail model.Service
	r.decode(t, &detail)
	if detail.CredentialCount != 6 || len(detail.Credentials) != 6 {
		t.Fatalf("详情应含 6 条凭据，实际 credential_count=%d len=%d", detail.CredentialCount, len(detail.Credentials))
	}
	if !detail.Expiring {
		t.Fatalf("含 3 天后到期凭据的服务 expiring 应为 true")
	}
	for _, dc := range detail.Credentials {
		if dc.Value != "" || dc.Value2 != "" {
			t.Fatalf("详情中的凭据不应包含明文: %+v", dc)
		}
		if dc.Masked == "" && dc.Masked2 == "" {
			t.Fatalf("详情中的凭据必须有脱敏值: %+v", dc)
		}
	}
	// 列表也应显示凭据数与到期标记
	r = c.get("/api/v1/services?q=" + queryEscape("凭据测试-QA-"+suffix))
	r.expect(t, 200)
	var lr listResp[model.Service]
	r.decode(t, &lr)
	if lr.Total != 1 || lr.Items[0].CredentialCount != 6 || !lr.Items[0].Expiring {
		t.Fatalf("列表凭据计数/到期标记不符: %+v", lr.Items)
	}

	// 更新（两个值都留空保留原密文）
	r = c.put(fmt.Sprintf("/api/v1/credentials/%d", cred.ID), map[string]any{
		"type": "key", "name": "改名凭据", "secret": "", "secret2": "", "expires_at": nil, "notes": "更新备注",
	})
	r.expect(t, 200)
	if strings.Contains(string(r.Body), secret) || strings.Contains(string(r.Body), id1) {
		t.Fatalf("更新凭据响应不应包含明文: %s", r)
	}
	var upd model.Credential
	r.decode(t, &upd)
	if upd.Name != "改名凭据" || upd.Notes != "更新备注" {
		t.Fatalf("凭据更新未生效: %+v", upd)
	}
	if upd.Masked != maskSecret(id1) || upd.Masked2 != maskSecret(secret) {
		t.Fatalf("留空 secret 更新后脱敏值应保持不变: %+v", upd)
	}
	// reveal 返回原始两个明文
	r = c.revealCredential(cred.ID)
	r.expect(t, 200)
	if cc := r.Header.Get("Cache-Control"); !strings.Contains(strings.ToLower(cc), "no-store") {
		t.Fatalf("reveal 响应应包含 Cache-Control: no-store，实际 %q", cc)
	}
	var rv okResp
	r.decode(t, &rv)
	if rv.Value != id1 || rv.Value2 != secret {
		t.Fatalf("reveal 应返回两个原明文: %+v", rv)
	}

	// 更新时只替换第二值
	newSecret2 := "qa-secret-new-" + randomHex(12)
	r = c.put(fmt.Sprintf("/api/v1/credentials/%d", cred.ID), map[string]any{
		"type": "key", "name": "改名凭据", "secret2": newSecret2, "expires_at": nil, "notes": "",
	})
	r.expect(t, 200)
	if strings.Contains(string(r.Body), newSecret2) {
		t.Fatalf("更新凭据响应不应包含新明文: %s", r)
	}
	r.decode(t, &upd)
	if upd.Masked != maskSecret(id1) || upd.Masked2 != maskSecret(newSecret2) {
		t.Fatalf("替换第二值后脱敏值不符: %+v", upd)
	}
	r = c.revealCredential(cred.ID)
	r.expect(t, 200)
	r.decode(t, &rv)
	if rv.Value != id1 || rv.Value2 != newSecret2 {
		t.Fatalf("更新第二值后 reveal 不符: %+v", rv)
	}

	// 更新：清除到期日
	r = c.put(fmt.Sprintf("/api/v1/credentials/%d", credSoon.ID), map[string]any{
		"type": "key", "name": "三天到期", "secret": "", "secret2": "", "expires_at": nil, "notes": "",
	})
	r.expect(t, 200)
	var cleared model.Credential
	r.decode(t, &cleared)
	if cleared.ExpiresAt != nil || cleared.Expiring {
		t.Fatalf("expires_at=null 更新应清除到期日: %+v", cleared)
	}
	detail = getServiceDetail(t, c, svc.ID)
	if detail.Expiring {
		t.Fatalf("清除唯一临近到期的凭据后服务 expiring 应为 false")
	}

	// 更新校验
	expectError(t, c.put(fmt.Sprintf("/api/v1/credentials/%d", cred.ID), map[string]any{"type": "oauth", "name": "x", "secret2": ""}), 400, "VALIDATION_ERROR")
	expectError(t, c.put(fmt.Sprintf("/api/v1/credentials/%d", cred.ID), map[string]any{"type": "key", "name": "x", "secret": "", "secret2": "", "expires_at": now.Add(-time.Hour).Format(time.RFC3339)}), 400, "VALIDATION_ERROR")
	expectError(t, c.put(fmt.Sprintf("/api/v1/credentials/%d", cred.ID), map[string]any{"type": "key", "name": "x", "secret2": strings.Repeat("s", 8193)}), 400, "VALIDATION_ERROR")
	expectError(t, c.put("/api/v1/credentials/999999", map[string]any{"type": "key", "name": "x", "secret": "qa-id", "secret2": "s"}), 404, "NOT_FOUND")
	expectError(t, c.put("/api/v1/credentials/xyz", map[string]any{"type": "key", "name": "x", "secret": "qa-id", "secret2": "s"}), 400, "VALIDATION_ERROR")
	// 更新失败后原明文未变
	r = c.revealCredential(cred.ID)
	r.expect(t, 200)
	r.decode(t, &rv)
	if rv.Value != id1 || rv.Value2 != newSecret2 {
		t.Fatalf("失败的更新不应影响原凭据明文")
	}

	// reveal 不存在 / 非数字
	expectError(t, c.revealCredential(999999), 404, "NOT_FOUND")
	expectError(t, c.post("/api/v1/credentials/abc/reveal", nil), 400, "VALIDATION_ERROR")

	// 删除
	r = c.delete(fmt.Sprintf("/api/v1/credentials/%d", credMid.ID))
	r.expect(t, 200)
	expectError(t, c.revealCredential(credMid.ID), 404, "NOT_FOUND")
	expectError(t, c.delete(fmt.Sprintf("/api/v1/credentials/%d", credMid.ID)), 404, "NOT_FOUND")
	expectError(t, c.delete("/api/v1/credentials/abc"), 400, "VALIDATION_ERROR")
	detail = getServiceDetail(t, c, svc.ID)
	if detail.CredentialCount != 5 {
		t.Fatalf("删除后凭据数应为 5，实际 %d", detail.CredentialCount)
	}

	// 第一值可选：key 可留空，bearer 可携带第一值
	noFirstSecret := "qa-secret-nofirst-" + randomHex(10)
	bearerID := "qa-bearer-id-" + randomHex(10)
	noFirst := c.createCredential(svc.ID, map[string]any{"type": "key", "name": "无第一值", "secret2": noFirstSecret})
	if noFirst.Masked != "" || noFirst.Masked2 != maskSecret(noFirstSecret) {
		t.Fatalf("key 省略第一值时脱敏异常: %+v", noFirst)
	}
	bearerWithFirst := c.createCredential(svc.ID, map[string]any{"type": "bearer", "name": "带第一值", "secret": bearerID, "secret2": noFirstSecret})
	if bearerWithFirst.Masked != maskSecret(bearerID) || bearerWithFirst.Masked2 != maskSecret(noFirstSecret) {
		t.Fatalf("bearer 携带第一值时脱敏异常: %+v", bearerWithFirst)
	}
	r = c.revealCredential(bearerWithFirst.ID)
	r.expect(t, 200)
	var bv okResp
	r.decode(t, &bv)
	if bv.Value != bearerID || bv.Value2 != noFirstSecret {
		t.Fatalf("bearer reveal 应返回两个原明文: %+v", bv)
	}

	// 审计：reveal 留痕且摘要不含明文；凭据类审计均不含明文
	revealLogs := fetchAllAudit(t, c, "action=credential.reveal&page_size=100")
	if len(revealLogs) < 3 {
		t.Fatalf("reveal 应至少产生 3 条审计（成功 reveal），实际 %d", len(revealLogs))
	}
	foundPlainFlag := false
	okReveal := 0
	for _, l := range revealLogs {
		if l.SourceType != "admin" || l.SourceName != "admin" {
			t.Fatalf("credential.reveal 审计来源字段不符: %+v", l)
		}
		if l.Status == "ok" {
			okReveal++
			if strings.Contains(l.Summary, "plaintext_exposed=true") {
				foundPlainFlag = true
			}
		}
	}
	if okReveal < 3 {
		t.Fatalf("应至少有 3 条成功的 credential.reveal 审计，实际 %d 条", okReveal)
	}
	if !foundPlainFlag {
		t.Fatalf("credential.reveal 审计摘要应包含 credential_id=N plaintext_exposed=true 语义，实际样例: %+v", revealLogs[0])
	}
	for _, action := range []string{"credential.create", "credential.update", "credential.delete"} {
		logs := fetchAllAudit(t, c, "action="+action+"&page_size=100")
		if len(logs) == 0 {
			t.Fatalf("缺少 %s 审计记录", action)
		}
	}
	auditRaw := auditRawAll(t, c)
	assertNoSecrets(t, "审计接口响应", auditRaw, id1, secret, newSecret2, maxSecret, noFirstSecret, bearerID)
}

// TestCredentialExpiryNormalization 验证带时区偏移的 expires_at 被规范化为 UTC（RFC3339 Z）且时间点不变。
func TestCredentialExpiryNormalization(t *testing.T) {
	_, c := newAdminTestServer(t)
	svc := createTestService(t, c, "到期时间规范化-QA-"+randSuffix(), nil)
	zone := time.FixedZone("UTC+8", 8*3600)
	exp := time.Now().Add(10 * 24 * time.Hour).Truncate(time.Second).In(zone).Format(time.RFC3339)
	if !strings.HasSuffix(exp, "+08:00") {
		t.Fatalf("测试数据构造异常: %q", exp)
	}
	cred := c.createCredential(svc.ID, map[string]any{
		"type": "key", "name": "带时区偏移", "secret": "qa-id-offset", "secret2": "qa-secret-offset-" + randomHex(8), "expires_at": exp,
	})
	if cred.ExpiresAt == nil {
		t.Fatalf("expires_at 不应为空")
	}
	stored := strings.TrimSpace(*cred.ExpiresAt)
	if !strings.HasSuffix(stored, "Z") {
		t.Fatalf("expires_at 应规范化为 UTC（以 Z 结尾），实际 %q", stored)
	}
	want, err := time.Parse(time.RFC3339, exp)
	if err != nil {
		t.Fatalf("解析期望时间失败: %v", err)
	}
	got, err := time.Parse(time.RFC3339, stored)
	if err != nil || !got.Equal(want) {
		t.Fatalf("expires_at 规范化后时间点应一致：期望 %s，实际 %q", want.Format(time.RFC3339), stored)
	}
	if !cred.Expiring {
		t.Fatalf("10 天后到期（默认阈值 14 天）应 expiring=true")
	}
}

// TestDeleteCascade 验证删除服务级联删除端点与凭据并返回影响计数。
func TestDeleteCascade(t *testing.T) {
	_, c := newAdminTestServer(t)
	suffix := randSuffix()
	svc := createTestService(t, c, "级联删除-QA-"+suffix, nil)
	epIDs := make([]int64, 0, 3)
	for i := 0; i < 3; i++ {
		ep := c.createEndpoint(svc.ID, map[string]any{"name": fmt.Sprintf("端点%d", i), "method": "GET", "url": fmt.Sprintf("/cascade/%d", i)})
		epIDs = append(epIDs, ep.ID)
	}
	secret := "qa-secret-cascade-" + randomHex(10)
	credIDs := make([]int64, 0, 2)
	for i := 0; i < 2; i++ {
		cr := c.createCredential(svc.ID, map[string]any{"type": "key", "name": fmt.Sprintf("凭据%d", i), "secret": fmt.Sprintf("qa-id-%d", i), "secret2": secret})
		credIDs = append(credIDs, cr.ID)
	}
	other := createTestService(t, c, "保留服务-QA-"+suffix, nil)
	otherEp := c.createEndpoint(other.ID, map[string]any{"name": "保留端点", "url": "/keep"})

	// 删除前确认级联影响计数
	detail := getServiceDetail(t, c, svc.ID)
	if detail.EndpointCount != 3 || detail.CredentialCount != 2 {
		t.Fatalf("删除前计数应为 3 端点 / 2 凭据，实际 %d / %d", detail.EndpointCount, detail.CredentialCount)
	}

	r := c.delete(fmt.Sprintf("/api/v1/services/%d", svc.ID))
	r.expect(t, 200)
	var del struct {
		Endpoints   int `json:"endpoints_deleted"`
		Credentials int `json:"credentials_deleted"`
	}
	r.decode(t, &del)
	if del.Endpoints != 3 || del.Credentials != 2 {
		t.Fatalf("删除级联应返回 {endpoints_deleted:3, credentials_deleted:2}，实际 %+v (%s)", del, r)
	}

	// 服务、端点、凭据均已删除
	expectError(t, c.get(fmt.Sprintf("/api/v1/services/%d", svc.ID)), 404, "NOT_FOUND")
	expectError(t, c.delete(fmt.Sprintf("/api/v1/services/%d", svc.ID)), 404, "NOT_FOUND")
	for _, id := range epIDs {
		expectError(t, c.put(fmt.Sprintf("/api/v1/endpoints/%d", id), map[string]any{"name": "x", "method": "GET", "url": "/x"}), 404, "NOT_FOUND")
	}
	for _, id := range credIDs {
		expectError(t, c.revealCredential(id), 404, "NOT_FOUND")
	}
	// 其他服务不受影响
	otherDetail := getServiceDetail(t, c, other.ID)
	if otherDetail.EndpointCount != 1 || len(otherDetail.Endpoints) != 1 || otherDetail.Endpoints[0].ID != otherEp.ID {
		t.Fatalf("其他服务不应受影响: %+v", otherDetail)
	}
	// 审计
	logs := fetchAllAudit(t, c, "action=service.delete&page_size=100")
	if len(logs) == 0 {
		t.Fatalf("删除服务应产生 service.delete 审计")
	}
	for _, l := range logs {
		if strings.Contains(l.Summary, secret) {
			t.Fatalf("service.delete 审计摘要不应包含凭据明文")
		}
	}
}

// TestTokensFlow 验证 MCP Token 创建仅返回一次明文、列表不含明文/哈希、更新、吊销与吊销后鉴权失败。
func TestTokensFlow(t *testing.T) {
	srv, c := newAdminTestServer(t)
	suffix := randSuffix()

	var tok model.Token
	var plaintext string
	r := c.post("/api/v1/tokens", map[string]any{"name": "Agent-QA-" + suffix})
	r.expect(t, 201)
	if cc := r.Header.Get("Cache-Control"); !strings.Contains(strings.ToLower(cc), "no-store") {
		t.Fatalf("创建 Token 响应应带 Cache-Control: no-store，实际 %q", cc)
	}
	var created struct {
		Token     model.Token `json:"token"`
		Plaintext string      `json:"plaintext"`
	}
	r.decode(t, &created)
	tok, plaintext = created.Token, created.Plaintext
	if !strings.HasPrefix(plaintext, "avt_") {
		t.Fatalf("Token 明文应以 avt_ 开头: %q", truncateStr(plaintext, 12))
	}
	if len(plaintext) < 4+43 {
		t.Fatalf("Token 明文长度不足（应 >= 47）: %d", len(plaintext))
	}
	if tok.ID <= 0 || tok.Name != "Agent-QA-"+suffix {
		t.Fatalf("创建 Token 返回结构不符: %+v", tok)
	}
	if tok.TokenPrefix != plaintext[:8] {
		t.Fatalf("token_prefix 应为明文前 8 字符 %q，实际 %q", plaintext[:8], tok.TokenPrefix)
	}
	if tok.AllowCredRead || tok.AllowCredWrite {
		t.Fatalf("新 Token 默认开关应均为 false: %+v", tok)
	}
	if tok.RevokedAt != nil || tok.LastUsedAt != nil {
		t.Fatalf("新 Token 的 revoked_at/last_used_at 应为 null: %+v", tok)
	}
	mustRFC3339(t, "created_at", tok.CreatedAt)

	// 列表不含明文与哈希
	r = c.get("/api/v1/tokens")
	r.expect(t, 200)
	body := r.text()
	if strings.Contains(body, plaintext) {
		t.Fatalf("Token 列表不应包含明文")
	}
	if strings.Contains(body, "token_hash") || strings.Contains(body, "tokenHash") {
		t.Fatalf("Token 列表不应包含哈希字段")
	}
	// 明文或其 SHA-256 的十六进制 / base64 均不应出现
	hashHex := sha256Hex(plaintext)
	hashRaw := sha256Raw(plaintext)
	for _, needle := range []string{hashHex, strings.ToUpper(hashHex), base64.StdEncoding.EncodeToString(hashRaw), base64.RawURLEncoding.EncodeToString(hashRaw)} {
		if strings.Contains(body, needle) {
			t.Fatalf("Token 列表不应包含明文哈希")
		}
	}
	var tl struct {
		Items []model.Token `json:"items"`
	}
	r.decode(t, &tl)
	found := false
	for _, it := range tl.Items {
		if it.ID == tok.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("Token 列表应包含新建的 Token %d", tok.ID)
	}

	// 校验：空名称 / 超长名称
	expectError(t, c.post("/api/v1/tokens", map[string]any{"name": "   "}), 400, "VALIDATION_ERROR")
	expectError(t, c.post("/api/v1/tokens", map[string]any{"name": strings.Repeat("名", 101)}), 400, "VALIDATION_ERROR")

	// 吊销前 MCP 可用
	initResp := mcpRawPOST(t, srv.BaseURL, plaintext, nil, mcpInitBody)
	initResp.expect(t, 200)

	// PATCH 更新开关与名称
	r = c.patch(fmt.Sprintf("/api/v1/tokens/%d", tok.ID), map[string]any{"allow_cred_read": true})
	r.expect(t, 200)
	var patched model.Token
	r.decode(t, &patched)
	if !patched.AllowCredRead || patched.AllowCredWrite || patched.Name != tok.Name {
		t.Fatalf("PATCH allow_cred_read=true 未生效或误改其他字段: %+v", patched)
	}
	r = c.patch(fmt.Sprintf("/api/v1/tokens/%d", tok.ID), map[string]any{"name": "Agent-QA-改名-" + suffix, "allow_cred_write": true})
	r.expect(t, 200)
	r.decode(t, &patched)
	if patched.Name != "Agent-QA-改名-"+suffix || !patched.AllowCredRead || !patched.AllowCredWrite {
		t.Fatalf("PATCH 名称/开关未生效: %+v", patched)
	}
	expectError(t, c.patch(fmt.Sprintf("/api/v1/tokens/%d", tok.ID), map[string]any{"name": strings.Repeat("名", 101)}), 400, "VALIDATION_ERROR")
	expectError(t, c.patch("/api/v1/tokens/999999", map[string]any{"name": "x"}), 404, "NOT_FOUND")
	expectError(t, c.patch("/api/v1/tokens/xyz", map[string]any{"name": "x"}), 400, "VALIDATION_ERROR")

	// 吊销
	r = c.delete(fmt.Sprintf("/api/v1/tokens/%d", tok.ID))
	r.expect(t, 200)
	r = c.get("/api/v1/tokens")
	r.expect(t, 200)
	r.decode(t, &tl)
	var revoked model.Token
	for _, it := range tl.Items {
		if it.ID == tok.ID {
			revoked = it
		}
	}
	if revoked.ID == 0 || revoked.RevokedAt == nil {
		t.Fatalf("吊销后 revoked_at 应非空: %+v", revoked)
	}
	mustRFC3339(t, "revoked_at", *revoked.RevokedAt)
	// 重复吊销幂等
	r = c.delete(fmt.Sprintf("/api/v1/tokens/%d", tok.ID))
	r.expect(t, 200)
	// 已吊销 Token 不允许修改开关 → 409
	expectError(t, c.patch(fmt.Sprintf("/api/v1/tokens/%d", tok.ID), map[string]any{"allow_cred_read": false}), 409, "CONFLICT")
	// 吊销不存在 → 404；非数字 → 400
	expectError(t, c.delete("/api/v1/tokens/999999"), 404, "NOT_FOUND")
	expectError(t, c.delete("/api/v1/tokens/abc"), 400, "VALIDATION_ERROR")

	// 吊销后 MCP 立即 401 + WWW-Authenticate: Bearer
	r = mcpRawPOST(t, srv.BaseURL, plaintext, nil, mcpInitBody)
	expectMCP401(t, r, "吊销后的 Token")
	// 审计记录 mcp.auth 失败且不包含 Token 明文
	logs := fetchAllAudit(t, c, "action=mcp.auth&page_size=100")
	if len(logs) == 0 {
		t.Fatalf("无效 Token 调用 MCP 应记录 mcp.auth 审计")
	}
	last := logs[0]
	if last.Status != "error" || last.SourceType != "mcp" || last.SourceName != "" {
		t.Fatalf("mcp.auth 审计字段应为 status=error, source_type=mcp, source_name=\"\": %+v", last)
	}
	auditRaw := auditRawAll(t, c)
	assertNoSecrets(t, "审计接口响应", auditRaw, plaintext)
	// 服务日志不得包含 Token 明文
	assertNoSecrets(t, "服务日志", srv.LogText(), plaintext)
}

// TestAudit 验证审计筛选（source_type/action/source_name/时间/分页）与写操作留痕。
func TestAudit(t *testing.T) {
	_, c := newAdminTestServer(t)
	suffix := randSuffix()
	svcName := "审计测试-QA-" + suffix

	// 产生一组写操作
	r := c.post("/api/v1/services", map[string]any{"name": svcName})
	r.expect(t, 201)
	createReqID := r.Header.Get("X-Request-Id")
	if len(createReqID) != 16 || !isHexString(createReqID) {
		t.Fatalf("X-Request-Id 应为 16 位 hex，实际 %q", createReqID)
	}
	var svc model.Service
	r.decode(t, &svc)
	ep := c.createEndpoint(svc.ID, map[string]any{"name": "审计端点", "url": "/audit"})
	cred := c.createCredential(svc.ID, map[string]any{"type": "key", "name": "审计凭据", "secret": "qa-id-audit", "secret2": "qa-secret-audit-" + randomHex(8)})
	c.revealCredential(cred.ID).expect(t, 200)
	c.createToken("审计Token-QA-" + suffix)
	c.put("/api/v1/settings", map[string]any{"expiry_warn_days": 15}).expect(t, 200)
	c.get("/api/v1/settings/export").expect(t, 200)
	c.put(fmt.Sprintf("/api/v1/endpoints/%d", ep.ID), map[string]any{"name": "审计端点2", "method": "GET", "url": "/audit2"}).expect(t, 200)
	c.delete(fmt.Sprintf("/api/v1/endpoints/%d", ep.ID)).expect(t, 200)
	// 失败写操作（重名冲突）
	expectError(t, c.post("/api/v1/services", map[string]any{"name": svcName}), 409, "CONFLICT")

	base := "/api/v1/audit"
	// 默认分页与排序
	var lr listResp[model.AuditLog]
	c.get(base).expect(t, 200).decode(t, &lr)
	if lr.Page != 1 || lr.PageSize != 20 {
		t.Fatalf("审计默认分页应为 page=1,page_size=20，实际 %d/%d", lr.Page, lr.PageSize)
	}
	if lr.Total < 9 || len(lr.Items) == 0 {
		t.Fatalf("审计记录数量不足: total=%d len=%d", lr.Total, len(lr.Items))
	}
	for i, it := range lr.Items {
		mustRFC3339(t, "audit.ts", it.TS)
		if it.RequestID == "" {
			t.Fatalf("审计记录缺少 request_id: %+v", it)
		}
		if i > 0 && lr.Items[i-1].ID <= it.ID {
			t.Fatalf("审计应按 id DESC 排序: %d 在 %d 之前", lr.Items[i-1].ID, it.ID)
		}
	}

	// 各写操作均留痕
	for _, action := range []string{"service.create", "endpoint.create", "endpoint.update", "endpoint.delete", "credential.create", "credential.reveal", "token.create", "settings.update", "data.export"} {
		logs := fetchAllAudit(t, c, "action="+action+"&page_size=100")
		if len(logs) == 0 {
			t.Fatalf("写操作 %s 未留审计记录", action)
		}
		okCount := 0
		for _, l := range logs {
			if l.Action != action {
				t.Fatalf("action 筛选返回了其他动作 %s", l.Action)
			}
			if l.SourceType != "admin" || l.SourceName != "admin" {
				t.Fatalf("%s 审计来源应为 admin/admin，实际 %s/%s", action, l.SourceType, l.SourceName)
			}
			if l.Status == "ok" {
				okCount++
			}
		}
		if okCount == 0 {
			t.Fatalf("写操作 %s 缺少 status=ok 的记录", action)
		}
	}

	// request_id 贯穿：创建服务响应的 X-Request-Id 应出现在对应审计中
	logs := fetchAllAudit(t, c, "action=service.create&page_size=100")
	matched := false
	for _, l := range logs {
		if l.RequestID == createReqID && l.Status == "ok" {
			matched = true
			if l.ObjectID != fmt.Sprintf("%d", svc.ID) {
				t.Logf("提示: service.create 审计 object_id=%q（期望为创建的服务 id %d）", l.ObjectID, svc.ID)
			}
		}
	}
	if !matched {
		t.Fatalf("service.create 的审计 request_id 应与响应头 X-Request-Id=%s 一致", createReqID)
	}

	// 失败的写操作也要留痕（status=error）
	errLogs := fetchAllAudit(t, c, "action=service.create&page_size=100")
	foundErr := false
	for _, l := range errLogs {
		if l.Status == "error" {
			foundErr = true
		}
	}
	if !foundErr {
		t.Fatalf("失败的重名创建应留下 status=error 的 service.create 审计")
	}

	// source_type / source_name 筛选
	var filtered listResp[model.AuditLog]
	c.get(base+"?source_type=admin&source_name=admin&page_size=100").expect(t, 200).decode(t, &filtered)
	if filtered.Total < 9 {
		t.Fatalf("source_type=admin&source_name=admin 应返回全部管理端审计，实际 total=%d", filtered.Total)
	}
	for _, l := range filtered.Items {
		if l.SourceType != "admin" || l.SourceName != "admin" {
			t.Fatalf("来源筛选失效: %+v", l)
		}
	}
	c.get(base+"?source_type=mcp").expect(t, 200).decode(t, &filtered)
	if filtered.Total != 0 {
		t.Fatalf("尚未调用 MCP 时 source_type=mcp 应返回 0 条，实际 %d", filtered.Total)
	}
	c.get(base+"?source_name=other").expect(t, 200).decode(t, &filtered)
	if filtered.Total != 0 {
		t.Fatalf("source_name=other 应返回 0 条，实际 %d", filtered.Total)
	}

	// 时间范围筛选
	from := time.Now().Add(-10 * time.Minute).UTC().Format(time.RFC3339)
	to := time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339)
	c.get(base+"?from="+queryEscape(from)+"&to="+queryEscape(to)).expect(t, 200).decode(t, &filtered)
	if filtered.Total < 9 {
		t.Fatalf("from/to 覆盖当前时间应返回全部记录，实际 %d", filtered.Total)
	}
	oldTo := time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339)
	c.get(base+"?to="+queryEscape(oldTo)).expect(t, 200).decode(t, &filtered)
	if filtered.Total != 0 {
		t.Fatalf("to=2 小时前应返回 0 条，实际 %d", filtered.Total)
	}
	futureFrom := time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339)
	c.get(base+"?from="+queryEscape(futureFrom)).expect(t, 200).decode(t, &filtered)
	if filtered.Total != 0 {
		t.Fatalf("from=2 小时后应返回 0 条，实际 %d", filtered.Total)
	}
	// 非法时间 → 400
	expectError(t, c.get(base+"?from=not-a-time"), 400, "VALIDATION_ERROR")
	expectError(t, c.get(base+"?to=2026-13-45"), 400, "VALIDATION_ERROR")
	// 非法 source_type？契约枚举 admin/mcp/system，筛选未知值返回 0 条（不限定）

	// 分页
	var p1, p2 listResp[model.AuditLog]
	c.get(base+"?page=1&page_size=3").expect(t, 200).decode(t, &p1)
	c.get(base+"?page=2&page_size=3").expect(t, 200).decode(t, &p2)
	if len(p1.Items) != 3 || len(p2.Items) != 3 || p1.PageSize != 3 || p2.Page != 2 {
		t.Fatalf("审计分页元数据/条数不符: p1=%d p2=%d", len(p1.Items), len(p2.Items))
	}
	if p1.Items[2].ID <= p2.Items[0].ID {
		t.Fatalf("审计第 2 页应延续倒序: p1 末条 id=%d, p2 首条 id=%d", p1.Items[2].ID, p2.Items[0].ID)
	}
	if p1.Total != p2.Total {
		t.Fatalf("不同页 total 应一致: %d vs %d", p1.Total, p2.Total)
	}
	expectError(t, c.get(base+"?page=0"), 400, "VALIDATION_ERROR")
	expectError(t, c.get(base+"?page=abc"), 400, "VALIDATION_ERROR")
	expectError(t, c.get(base+"?page_size=0"), 400, "VALIDATION_ERROR")
	expectError(t, c.get(base+"?page_size=101"), 400, "VALIDATION_ERROR")
	expectError(t, c.get(base+"?page_size=abc"), 400, "VALIDATION_ERROR")
}

// TestSettings 验证设置读取、更新范围校验与到期提醒联动。
func TestSettings(t *testing.T) {
	srv, c := newAdminTestServer(t)

	r := c.get("/api/v1/settings")
	r.expect(t, 200)
	if strings.Contains(r.text(), "admin_password_hash") || strings.Contains(strings.ToLower(r.text()), "argon2") || strings.Contains(r.text(), "$argon2id$") {
		t.Fatalf("设置接口不应返回密码哈希等敏感键: %s", r)
	}
	var st model.Settings
	r.decode(t, &st)
	if st.ExpiryWarnDays != 14 {
		t.Fatalf("默认 expiry_warn_days 应为 14，实际 %d", st.ExpiryWarnDays)
	}
	if st.SchemaVersion != 2 {
		t.Fatalf("schema_version 应为 2，实际 %d", st.SchemaVersion)
	}
	if st.AppVersion == "" {
		t.Fatalf("app_version 不应为空")
	}
	if !strings.EqualFold(cleanPath(st.DBPath), cleanPath(srv.DBPath)) {
		t.Fatalf("db_path 应为 %q，实际 %q", srv.DBPath, st.DBPath)
	}

	// 更新
	r = c.put("/api/v1/settings", map[string]any{"expiry_warn_days": 30})
	r.expect(t, 200)
	var upd model.Settings
	r.decode(t, &upd)
	if upd.ExpiryWarnDays != 30 {
		t.Fatalf("更新后 expiry_warn_days 应为 30，实际 %d", upd.ExpiryWarnDays)
	}
	c.get("/api/v1/settings").expect(t, 200).decode(t, &st)
	if st.ExpiryWarnDays != 30 {
		t.Fatalf("设置未持久化: %d", st.ExpiryWarnDays)
	}
	// 边界合法值
	c.put("/api/v1/settings", map[string]any{"expiry_warn_days": 1}).expect(t, 200)
	c.put("/api/v1/settings", map[string]any{"expiry_warn_days": 365}).expect(t, 200)
	// 越界 / 类型非法 → 400
	for _, bad := range []any{0, 366, -1, "abc", 1.5, nil} {
		expectError(t, c.put("/api/v1/settings", map[string]any{"expiry_warn_days": bad}), 400, "VALIDATION_ERROR")
	}
	// 未知字段 → 400
	expectError(t, c.put("/api/v1/settings", map[string]any{"expiry_warn_days": 14, "extra": 1}), 400, "VALIDATION_ERROR")
	// 越界失败后设置保持 365
	c.get("/api/v1/settings").expect(t, 200).decode(t, &st)
	if st.ExpiryWarnDays != 365 {
		t.Fatalf("非法更新不应改变设置，当前 %d", st.ExpiryWarnDays)
	}

	// 到期提醒联动：凭据 20 天后到期
	c.put("/api/v1/settings", map[string]any{"expiry_warn_days": 14}).expect(t, 200)
	svc := createTestService(t, c, "到期测试-QA-"+randSuffix(), nil)
	exp := time.Now().UTC().Add(20 * 24 * time.Hour).Format(time.RFC3339)
	cred := c.createCredential(svc.ID, map[string]any{"type": "key", "name": "20天到期", "secret": "qa-id-exp", "secret2": "qa-secret-exp-" + randomHex(8), "expires_at": exp})
	if cred.Expiring {
		t.Fatalf("阈值 14 天时 20 天后到期的凭据不应 expiring")
	}
	if getServiceDetail(t, c, svc.ID).Expiring {
		t.Fatalf("阈值 14 天时服务 expiring 应为 false")
	}
	c.put("/api/v1/settings", map[string]any{"expiry_warn_days": 30}).expect(t, 200)
	detail := getServiceDetail(t, c, svc.ID)
	if !detail.Expiring || len(detail.Credentials) != 1 || !detail.Credentials[0].Expiring {
		t.Fatalf("阈值 30 天时 20 天后到期的凭据应 expiring: %+v", detail)
	}
	c.put("/api/v1/settings", map[string]any{"expiry_warn_days": 1}).expect(t, 200)
	if getServiceDetail(t, c, svc.ID).Expiring {
		t.Fatalf("阈值 1 天时 20 天后到期的凭据不应 expiring")
	}

	// 审计留痕
	if logs := fetchAllAudit(t, c, "action=settings.update&page_size=100"); len(logs) < 4 {
		t.Fatalf("settings.update 审计记录不足: %d", len(logs))
	}

	// 未登录 → 401
	anon := newClient(t, srv.BaseURL, true)
	expectError(t, anon.get("/api/v1/settings"), 401, "UNAUTHORIZED")
	expectError(t, anon.put("/api/v1/settings", map[string]any{"expiry_warn_days": 7}), 401, "UNAUTHORIZED")
	expectError(t, anon.get("/api/v1/settings/export"), 401, "UNAUTHORIZED")
}

func cleanPath(p string) string {
	return strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
}

// findExportService 在导出数据中按名称查找服务。
func findExportService(t *testing.T, data *model.ExportData, name string) *model.ExportService {
	t.Helper()
	for i := range data.Services {
		if data.Services[i].Name == name {
			return &data.Services[i]
		}
	}
	t.Fatalf("导出数据中未找到服务 %q，现有: %v", name, exportServiceNames(data))
	return nil
}

func exportServiceNames(data *model.ExportData) []string {
	out := make([]string, 0, len(data.Services))
	for _, s := range data.Services {
		out = append(out, s.Name)
	}
	return out
}

func cloneExport(t *testing.T, in model.ExportData) model.ExportData {
	t.Helper()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("序列化导出数据失败: %v", err)
	}
	var out model.ExportData
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("反序列化导出数据失败: %v", err)
	}
	return out
}

// TestExportImport 验证导出（不含/含密文凭据）、导入全量覆盖与非法导入回滚。
func TestExportImport(t *testing.T) {
	_, c := newAdminTestServer(t)
	suffix := randSuffix()
	nameA := "导出A-QA-" + suffix
	nameB := "导出B-QA-" + suffix
	svcA := createTestService(t, c, nameA, map[string]any{
		"website": "https://a.example.com", "console_url": "https://console.a.example.com",
		"docs_url": "https://docs.a.example.com", "notes": "导出服务A", "tags": []string{"导出", "核心"},
	})
	c.createEndpoint(svcA.ID, map[string]any{"name": "A端点1", "method": "POST", "url": "https://a.example.com/v1/x", "params_desc": "p1", "notes": "n1"})
	c.createEndpoint(svcA.ID, map[string]any{"name": "A端点2", "method": "GET", "url": "/a/health"})
	idExport := "qa-id-export-" + randomHex(8)
	secret := "qa-secret-export-" + randomHex(12)
	credA := c.createCredential(svcA.ID, map[string]any{"type": "key", "name": "导出凭据", "secret": idExport, "secret2": secret, "expires_at": nil, "notes": "导出备注"})
	if credA.ID <= 0 {
		t.Fatalf("创建导出凭据失败")
	}
	createTestService(t, c, nameB, map[string]any{"website": "https://b.example.com"})
	c.put("/api/v1/settings", map[string]any{"expiry_warn_days": 21}).expect(t, 200)
	tok, plaintext, _ := c.createToken("导出保留Token-QA-" + suffix)

	// ---- 导出（不含凭据）----
	r := c.get("/api/v1/settings/export")
	r.expect(t, 200)
	rawNoCred := r.text()
	if strings.Contains(rawNoCred, "ciphertext") || strings.Contains(rawNoCred, "nonce") {
		t.Fatalf("include_credentials 默认 false 时不应包含 ciphertext/nonce: %s", truncateStr(rawNoCred, 600))
	}
	assertNoSecrets(t, "导出（不含凭据）", rawNoCred, idExport, secret)
	var expNoCred model.ExportData
	r.decode(t, &expNoCred)
	if expNoCred.SchemaVersion != 2 {
		t.Fatalf("schemaVersion 应为 2，实际 %d", expNoCred.SchemaVersion)
	}
	mustRFC3339(t, "exportedAt", expNoCred.ExportedAt)
	if expNoCred.AppVersion == "" {
		t.Fatalf("appVersion 不应为空")
	}
	if expNoCred.Settings.ExpiryWarnDays != 21 {
		t.Fatalf("导出 settings.expiryWarnDays 应为 21，实际 %d", expNoCred.Settings.ExpiryWarnDays)
	}
	aEx := findExportService(t, &expNoCred, nameA)
	if len(aEx.Tags) != 2 || aEx.Tags[0] != "导出" || len(aEx.Endpoints) != 2 {
		t.Fatalf("导出服务A 标签/端点不符: %+v", aEx)
	}
	if len(aEx.Credentials) != 0 {
		t.Fatalf("不含凭据导出不应包含 credentials: %+v", aEx.Credentials)
	}
	if aEx.Endpoints[0].Name != "A端点1" || aEx.Endpoints[0].Method != "POST" || aEx.Endpoints[0].ParamsDesc != "p1" {
		t.Fatalf("导出端点字段不符: %+v", aEx.Endpoints[0])
	}
	findExportService(t, &expNoCred, nameB)

	// ---- 导出（含凭据，仅密文/nonce，不含明文）----
	r = c.get("/api/v1/settings/export?include_credentials=true")
	r.expect(t, 200)
	rawWithCred := r.text()
	assertNoSecrets(t, "导出（含凭据）", rawWithCred, idExport, secret, plaintext)
	for _, key := range []string{`"schemaVersion"`, `"exportedAt"`, `"appVersion"`, `"consoleUrl"`, `"docsUrl"`, `"expiryWarnDays"`, `"keyVersion"`, `"ciphertext"`, `"nonce"`, `"ciphertext2"`, `"nonce2"`} {
		if !strings.Contains(rawWithCred, key) {
			t.Fatalf("导出 JSON 缺少 camelCase 字段 %s", key)
		}
	}
	var exported model.ExportData
	r.decode(t, &exported)
	aCreds := findExportService(t, &exported, nameA).Credentials
	if len(aCreds) != 1 {
		t.Fatalf("含凭据导出应包含 1 条凭据，实际 %d", len(aCreds))
	}
	ec := aCreds[0]
	if ec.Type != "key" || ec.Name != "导出凭据" || ec.Notes != "导出备注" || ec.ExpiresAt != nil || ec.KeyVersion != 1 {
		t.Fatalf("导出凭据元数据不符: %+v", ec)
	}
	ct, err := base64.StdEncoding.DecodeString(ec.Ciphertext2)
	if err != nil || len(ct) <= 16 {
		t.Fatalf("导出 ciphertext2 应为非空 base64（GCM 密文+16 字节 tag）: err=%v len=%d", err, len(ct))
	}
	nonce, err := base64.StdEncoding.DecodeString(ec.Nonce2)
	if err != nil || len(nonce) != 12 {
		t.Fatalf("导出 nonce2 应为 12 字节 base64: err=%v len=%d", err, len(nonce))
	}
	if ct1, err := base64.StdEncoding.DecodeString(ec.Ciphertext); err != nil || len(ct1) <= 16 {
		t.Fatalf("导出 ciphertext（第一值）应为非空 base64: err=%v len=%d", err, len(ct1))
	}
	if bEx := findExportService(t, &exported, nameB); len(bEx.Credentials) != 0 {
		t.Fatalf("服务B 无凭据，导出不应包含 credentials")
	}

	// ---- 导入：全量覆盖（改名A、新增C、删除B、改 expiry）----
	imported := cloneExport(t, exported)
	aImp := findExportService(t, &imported, nameA)
	aImp.Name = "导入A-QA-" + suffix
	aImp.Tags = []string{"导入标签"}
	aImp.Endpoints = []model.ExportEndpoint{{Name: "导入端点1", Method: "POST", URL: "https://import.example.com/v1/a", ParamsDesc: "p", Notes: "n"}}
	newC := model.ExportService{
		Name: "导入C-QA-" + suffix, Website: "https://c.example.com", Notes: "导入新增服务", Tags: []string{"导入标签"},
		Endpoints: []model.ExportEndpoint{{Name: "C端点", Method: "GET", URL: "/c/health"}},
	}
	imported.Services = []model.ExportService{*aImp, newC}
	imported.Settings.ExpiryWarnDays = 7

	r = c.post("/api/v1/settings/import", &imported)
	r.expect(t, 200)
	var impRes struct {
		Services    int `json:"services"`
		Endpoints   int `json:"endpoints"`
		Credentials int `json:"credentials"`
	}
	r.decode(t, &impRes)
	if impRes.Services != 2 || impRes.Endpoints != 2 || impRes.Credentials != 1 {
		t.Fatalf("导入结果计数应为 {2,2,1}，实际 %+v (%s)", impRes, r)
	}

	// 导入后的资产状态
	var lr listResp[model.Service]
	c.get("/api/v1/services?page_size=100").expect(t, 200).decode(t, &lr)
	if lr.Total != 2 {
		t.Fatalf("全量覆盖后应剩 2 个服务，实际 total=%d (%v)", lr.Total, serviceIDs(lr.Items))
	}
	names := map[string]int64{}
	for _, it := range lr.Items {
		names[it.Name] = it.ID
	}
	if _, ok := names["导入A-QA-"+suffix]; !ok {
		t.Fatalf("导入后缺少服务 导入A: %v", names)
	}
	if _, ok := names["导入C-QA-"+suffix]; !ok {
		t.Fatalf("导入后缺少服务 导入C: %v", names)
	}
	if _, ok := names[nameA]; ok {
		t.Fatalf("旧服务 %s 应被全量覆盖删除", nameA)
	}
	if _, ok := names[nameB]; ok {
		t.Fatalf("旧服务 %s（未在新数据中）应被删除", nameB)
	}
	// 设置随之更新
	var st model.Settings
	c.get("/api/v1/settings").expect(t, 200).decode(t, &st)
	if st.ExpiryWarnDays != 7 {
		t.Fatalf("导入后 expiry_warn_days 应为 7，实际 %d", st.ExpiryWarnDays)
	}
	// 导入A 详情：标签/端点/凭据，且凭据可解密（同主密钥导入密文）
	detailA := getServiceDetail(t, c, names["导入A-QA-"+suffix])
	if detailA.Tags == nil || len(detailA.Tags) != 1 || detailA.Tags[0] != "导入标签" {
		t.Fatalf("导入A 标签不符: %v", detailA.Tags)
	}
	if detailA.EndpointCount != 1 || len(detailA.Endpoints) != 1 || detailA.Endpoints[0].Name != "导入端点1" || detailA.Endpoints[0].Method != "POST" {
		t.Fatalf("导入A 端点不符: %+v", detailA.Endpoints)
	}
	if len(detailA.Credentials) != 1 || detailA.Credentials[0].Masked != maskSecret(idExport) || detailA.Credentials[0].Masked2 != maskSecret(secret) {
		t.Fatalf("导入A 双值脱敏不符: %+v", detailA.Credentials)
	}
	r = c.revealCredential(detailA.Credentials[0].ID)
	r.expect(t, 200)
	var rv okResp
	r.decode(t, &rv)
	if rv.Value != idExport || rv.Value2 != secret {
		t.Fatalf("导入的凭据应可用同一主密钥解密还原两个明文: %+v", rv)
	}
	// Token / 会话 / 审计不受导入影响
	var tl struct {
		Items []model.Token `json:"items"`
	}
	c.get("/api/v1/tokens").expect(t, 200).decode(t, &tl)
	tokKept := false
	for _, it := range tl.Items {
		if it.ID == tok.ID && it.Name == tok.Name {
			tokKept = true
		}
	}
	if !tokKept {
		t.Fatalf("导入不应影响 MCP Token")
	}
	c.get("/api/v1/auth/me").expect(t, 200)
	impLogs := fetchAllAudit(t, c, "action=data.import&page_size=100")
	if len(impLogs) == 0 || impLogs[0].Status != "ok" {
		t.Fatalf("导入应留下 data.import 审计（status=ok）")
	}
	if logs := fetchAllAudit(t, c, "action=service.create&page_size=100"); len(logs) < 1 {
		t.Fatalf("导入不应清空历史审计")
	}

	// 校验失败导入的原子回滚
	checkUnchanged := func(label string) {
		t.Helper()
		var sl listResp[model.Service]
		c.get("/api/v1/services?page_size=100").expect(t, 200).decode(t, &sl)
		if sl.Total != 2 {
			t.Fatalf("%s: 回滚后服务数应仍为 2，实际 %d", label, sl.Total)
		}
		nameSet := map[string]bool{}
		for _, it := range sl.Items {
			nameSet[it.Name] = true
		}
		if !nameSet["导入A-QA-"+suffix] || !nameSet["导入C-QA-"+suffix] {
			t.Fatalf("%s: 回滚后服务集合被改变: %v", label, sl.Items)
		}
		var s model.Settings
		c.get("/api/v1/settings").expect(t, 200).decode(t, &s)
		if s.ExpiryWarnDays != 7 {
			t.Fatalf("%s: 回滚后 expiry_warn_days 应仍为 7，实际 %d", label, s.ExpiryWarnDays)
		}
		var lr2 listResp[model.Service]
		c.get("/api/v1/services?q="+queryEscape("不应出现")).expect(t, 200).decode(t, &lr2)
		if lr2.Total != 0 {
			t.Fatalf("%s: 非法导入数据不应写入数据库（发现 %d 条“不应出现”服务）", label, lr2.Total)
		}
		// 凭据仍可解密
		gotA := getServiceDetail(t, c, names["导入A-QA-"+suffix])
		if len(gotA.Credentials) != 1 {
			t.Fatalf("%s: 回滚后凭据丢失", label)
		}
		rr := c.revealCredential(gotA.Credentials[0].ID)
		rr.expect(t, 200)
		var v okResp
		rr.decode(t, &v)
		if v.Value != idExport || v.Value2 != secret {
			t.Fatalf("%s: 回滚后凭据明文被破坏: %+v", label, v)
		}
	}

	// 非法导入 1：schemaVersion != 2（必须在清空数据前拒绝）
	bad := cloneExport(t, imported)
	bad.SchemaVersion = 1
	bad.Settings.ExpiryWarnDays = 99
	bad.Services[0].Name = "不应出现-SchemaV1-QA-" + suffix
	expectError(t, c.post("/api/v1/settings/import", &bad), 400, "VALIDATION_ERROR")
	checkUnchanged("schemaVersion=1")

	bad = cloneExport(t, imported)
	bad.SchemaVersion = 0
	bad.Services[0].Name = "不应出现-SchemaV0-QA-" + suffix
	expectError(t, c.post("/api/v1/settings/import", &bad), 400, "VALIDATION_ERROR")
	checkUnchanged("schemaVersion=0")

	// 非法导入 2：中间条目非法（第二个服务的端点 method 非法）→ 整批回滚
	bad = cloneExport(t, imported)
	bad.Settings.ExpiryWarnDays = 99
	bad.Services[0].Name = "不应出现-端点非法-QA-" + suffix
	bad.Services[1].Endpoints = append(bad.Services[1].Endpoints, model.ExportEndpoint{Name: "坏端点", Method: "TRACE", URL: "/bad"})
	expectError(t, c.post("/api/v1/settings/import", &bad), 400, "VALIDATION_ERROR")
	checkUnchanged("端点 method 非法")

	// 非法导入 3：服务名为空白
	bad = cloneExport(t, imported)
	bad.Services[0].Name = "   "
	bad.Services[1].Name = "不应出现-空名-QA-" + suffix
	expectError(t, c.post("/api/v1/settings/import", &bad), 400, "VALIDATION_ERROR")
	checkUnchanged("服务名空白")

	// 非法导入 4：非 JSON / 未知字段
	expectError(t, c.post("/api/v1/settings/import", `{"schemaVersion":`), 400, "VALIDATION_ERROR")
	expectError(t, c.post("/api/v1/settings/import", `{"schemaVersion":2,"exportedAt":"2026-01-01T00:00:00Z","appVersion":"x","services":[],"settings":{"expiryWarnDays":14},"unknown":1}`), 400, "VALIDATION_ERROR")
	checkUnchanged("非法 JSON/未知字段")

	// data.import 失败也留痕
	impLogs = fetchAllAudit(t, c, "action=data.import&page_size=100")
	errImport := false
	for _, l := range impLogs {
		if l.Status == "error" {
			errImport = true
		}
	}
	if !errImport {
		t.Fatalf("失败的导入应留下 status=error 的 data.import 审计")
	}
	// 非法导入 5：存在重复服务名（大小写/空白不敏感）→ 400 且回滚
	bad = cloneExport(t, imported)
	bad.Services[1].Name = "  " + strings.ToUpper(bad.Services[0].Name) + "  "
	expectError(t, c.post("/api/v1/settings/import", &bad), 400, "VALIDATION_ERROR")
	checkUnchanged("重复服务名")

	// 导入相关审计/导出不含凭据明文
	assertNoSecrets(t, "导入后审计响应", auditRawAll(t, c), secret)
	r = c.get("/api/v1/settings/export?include_credentials=true")
	r.expect(t, 200)
	assertNoSecrets(t, "导入后再导出", r.text(), secret)

	// 空数据全量导入：清空全部服务，计数为 0
	empty := cloneExport(t, imported)
	empty.Services = []model.ExportService{}
	empty.Settings.ExpiryWarnDays = 14
	r = c.post("/api/v1/settings/import", &empty)
	r.expect(t, 200)
	r.decode(t, &impRes)
	if impRes.Services != 0 || impRes.Endpoints != 0 || impRes.Credentials != 0 {
		t.Fatalf("空导入计数应为 {0,0,0}，实际 %+v", impRes)
	}
	c.get("/api/v1/services?page_size=100").expect(t, 200).decode(t, &lr)
	if lr.Total != 0 {
		t.Fatalf("空数据全量导入后应无服务，实际 total=%d", lr.Total)
	}
	c.get("/api/v1/settings").expect(t, 200).decode(t, &st)
	if st.ExpiryWarnDays != 14 {
		t.Fatalf("空数据导入后 expiry_warn_days 应为 14，实际 %d", st.ExpiryWarnDays)
	}
}

// TestErrorsAndPaths 验证路径参数校验、404、非法 JSON、未知字段、体积上限与错误体不泄露内部细节。
func TestErrorsAndPaths(t *testing.T) {
	_, c := newAdminTestServer(t)

	// JSON 响应 Content-Type 应为 application/json; charset=utf-8
	r := c.get("/api/v1/services")
	r.expect(t, 200)
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if !strings.Contains(ct, "application/json") || !strings.Contains(ct, "charset=utf-8") {
		t.Fatalf("JSON 响应 Content-Type 应为 application/json; charset=utf-8，实际 %q", r.Header.Get("Content-Type"))
	}

	// 路径 {id} 非正整数 → 400 VALIDATION_ERROR
	badPaths := []struct {
		method string
		path   string
	}{
		{"GET", "/api/v1/services/abc"},
		{"PUT", "/api/v1/services/abc"},
		{"DELETE", "/api/v1/services/abc"},
		{"GET", "/api/v1/services/0"},
		{"GET", "/api/v1/services/-1"},
		{"PUT", "/api/v1/services/0"},
		{"DELETE", "/api/v1/services/0"},
		{"POST", "/api/v1/services/abc/endpoints"},
		{"POST", "/api/v1/services/0/endpoints"},
		{"POST", "/api/v1/services/abc/credentials"},
		{"PUT", "/api/v1/endpoints/abc"},
		{"DELETE", "/api/v1/endpoints/abc"},
		{"PUT", "/api/v1/credentials/abc"},
		{"DELETE", "/api/v1/credentials/abc"},
		{"POST", "/api/v1/credentials/abc/reveal"},
		{"PATCH", "/api/v1/tokens/abc"},
		{"DELETE", "/api/v1/tokens/abc"},
	}
	for _, bp := range badPaths {
		var body any
		if bp.method != "GET" && bp.method != "DELETE" {
			body = map[string]any{}
		}
		expectError(t, c.do(bp.method, bp.path, body), 400, "VALIDATION_ERROR")
	}

	// 不存在的资源 → 404 NOT_FOUND
	notFound := []struct {
		method string
		path   string
		body   any
	}{
		{"GET", "/api/v1/services/999999", nil},
		{"PUT", "/api/v1/services/999999", map[string]any{"name": "不存在"}},
		{"DELETE", "/api/v1/services/999999", nil},
		{"POST", "/api/v1/services/999999/endpoints", map[string]any{"name": "x", "url": "/x"}},
		{"POST", "/api/v1/services/999999/credentials", map[string]any{"type": "key", "name": "x", "secret": "qa-id", "secret2": "qa-secret-123456"}},
		{"PUT", "/api/v1/endpoints/999999", map[string]any{"name": "x", "method": "GET", "url": "/x"}},
		{"DELETE", "/api/v1/endpoints/999999", nil},
		{"PUT", "/api/v1/credentials/999999", map[string]any{"type": "key", "name": "x", "secret": "", "secret2": ""}},
		{"DELETE", "/api/v1/credentials/999999", nil},
		{"POST", "/api/v1/credentials/999999/reveal", nil},
		{"PATCH", "/api/v1/tokens/999999", map[string]any{"name": "x"}},
		{"DELETE", "/api/v1/tokens/999999", nil},
	}
	for _, nf := range notFound {
		expectError(t, c.do(nf.method, nf.path, nf.body), 404, "NOT_FOUND")
	}

	// 非法 JSON / 未知字段 / 类型错误 → 400
	badBodies := []struct {
		label  string
		method string
		path   string
		body   any
	}{
		{"截断 JSON", "POST", "/api/v1/services", `{"name":`},
		{"数组而非对象", "POST", "/api/v1/services", `[]`},
		{"类型错误", "POST", "/api/v1/services", `{"name":123}`},
		{"未知字段", "POST", "/api/v1/services", `{"name":"未知字段-QA","evil":true}`},
		{"空请求体", "POST", "/api/v1/services", ``},
		{"设置未知字段", "PUT", "/api/v1/settings", `{"expiry_warn_days":14,"unknown":1}`},
		{"Token 未知字段", "POST", "/api/v1/tokens", `{"name":"x","extra":1}`},
		{"Token 空名称近似类型", "POST", "/api/v1/tokens", `{"name":["a"]}`},
	}
	for _, bb := range badBodies {
		t.Run(bb.label, func(t *testing.T) {
			expectError(t, c.do(bb.method, bb.path, bb.body), 400, "VALIDATION_ERROR")
		})
	}

	// 请求体超过 1 MiB → 400 VALIDATION_ERROR 且无内部细节
	huge := strings.Repeat("a", 1<<20+2048)
	expectError(t, c.post("/api/v1/services", map[string]any{"name": "超大请求-QA-" + randSuffix(), "notes": huge}), 400, "VALIDATION_ERROR")

	// 未知 API 路径 → 404
	r = c.get("/api/v1/does-not-exist")
	if r.Status != 404 {
		t.Fatalf("未知 API 路径应返回 404，实际 %s", r)
	}
	r = c.get("/api/v2/services")
	if r.Status != 404 {
		t.Fatalf("未知 API 前缀应返回 404，实际 %s", r)
	}

	// 注入类输入作为普通数据被参数化处理（不报错、不泄露 SQL）
	for _, q := range []string{"' OR 1=1 --", "%", "_", "'; DROP TABLE services; --", "<script>alert(1)</script>"} {
		r := c.get("/api/v1/services?q=" + queryEscape(q))
		r.expect(t, 200)
		var lr listResp[model.Service]
		r.decode(t, &lr)
		if lr.Total != 0 {
			t.Fatalf("注入类 q=%q 不应命中任何服务，实际 total=%d", q, lr.Total)
		}
		assertNoInternalLeak(t, "列表查询响应", r.text())
	}
	// 特殊字符名称可正常创建/读取（参数化查询）
	weird := "特殊名称-'\"<>&-%_" + randSuffix()
	svc := createTestService(t, c, weird, map[string]any{"notes": "'; DROP TABLE services; --"})
	got := getServiceDetail(t, c, svc.ID)
	if got.Name != weird {
		t.Fatalf("特殊字符服务名读写不一致: want %q got %q", weird, got.Name)
	}
	// 数据表仍完好
	c.get("/api/v1/services").expect(t, 200)
}

// TestStaticAssetsAndProbes 验证静态首页、安全响应头、SPA 回退与探针。
func TestStaticAssetsAndProbes(t *testing.T) {
	srv := startServer(t, serverOpts{InitialAdminPassword: testAdminPassword})
	anon := newClient(t, srv.BaseURL, true)

	r := anon.get("/")
	r.expect(t, 200)
	if ct := r.Header.Get("Content-Type"); !strings.Contains(strings.ToLower(ct), "text/html") {
		t.Fatalf("首页 Content-Type 应为 text/html，实际 %q", ct)
	}
	bodyLower := strings.ToLower(r.text())
	if !strings.Contains(bodyLower, "<html") && !strings.Contains(bodyLower, "<!doctype") {
		t.Fatalf("首页应返回 HTML 文档: %s", truncateStr(r.text(), 200))
	}
	// 安全响应头
	csp := r.Header.Get("Content-Security-Policy")
	for _, d := range []string{"default-src 'self'", "img-src 'self' data:", "style-src 'self' 'unsafe-inline'"} {
		if !strings.Contains(csp, d) {
			t.Fatalf("CSP 缺少指令 %q，实际 %q", d, csp)
		}
	}
	if strings.Contains(csp, "unsafe-eval") {
		t.Fatalf("CSP 不应包含 unsafe-eval: %q", csp)
	}
	if got := r.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options 应为 nosniff，实际 %q", got)
	}
	if got := r.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options 应为 DENY，实际 %q", got)
	}
	if got := r.Header.Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("Referrer-Policy 应为 no-referrer，实际 %q", got)
	}
	// X-Request-Id：16 位 hex
	rid := r.Header.Get("X-Request-Id")
	if len(rid) != 16 || !isHexString(rid) {
		t.Fatalf("X-Request-Id 应为 16 位 hex，实际 %q", rid)
	}

	// index.html 不应引用外部 CDN 资源（运行时禁止外链）
	if regexp.MustCompile(`(?i)(?:src|href)="https?://`).MatchString(r.text()) {
		t.Fatalf("index.html 不应引用外部 http(s) 资源: %s", truncateStr(r.text(), 600))
	}
	// index.html 引用的构建产物 /assets/* 均可访问且带长缓存
	assetRe := regexp.MustCompile(`(?:src|href)="(/assets/[^"]+)"`)
	refs := assetRe.FindAllStringSubmatch(r.text(), -1)
	if len(refs) == 0 {
		t.Fatalf("index.html 应引用 /assets/* 前端构建产物（当前可能仍是占位页）")
	}
	for _, m := range refs {
		ar := anon.get(m[1])
		ar.expect(t, 200)
		if len(ar.Body) == 0 {
			t.Fatalf("静态资源 %s 内容为空", m[1])
		}
		cc := ar.Header.Get("Cache-Control")
		if !strings.Contains(cc, "immutable") || !strings.Contains(cc, "max-age=31536000") {
			t.Fatalf("带哈希静态资源 %s 应设置长缓存（max-age=31536000, immutable），实际 Cache-Control=%q", m[1], cc)
		}
		ct := strings.ToLower(ar.Header.Get("Content-Type"))
		if strings.HasSuffix(m[1], ".js") && !strings.Contains(ct, "javascript") {
			t.Fatalf("静态资源 %s Content-Type 应为 javascript，实际 %q", m[1], ct)
		}
		if strings.HasSuffix(m[1], ".css") && !strings.Contains(ct, "text/css") {
			t.Fatalf("静态资源 %s Content-Type 应为 text/css，实际 %q", m[1], ct)
		}
	}

	// SPA History 路由回退
	for _, p := range []string{"/login", "/services/12", "/tokens", "/audit", "/settings"} {
		rr := anon.get(p)
		rr.expect(t, 200)
		if ct := strings.ToLower(rr.Header.Get("Content-Type")); !strings.Contains(ct, "text/html") {
			t.Fatalf("SPA 路由 %s 应回退到 HTML，实际 Content-Type=%q", p, ct)
		}
		if !strings.Contains(strings.ToLower(rr.text()), "<html") && !strings.Contains(strings.ToLower(rr.text()), "<!doctype") {
			t.Fatalf("SPA 路由 %s 返回内容不是 HTML", p)
		}
	}
	// 不存在的带扩展名静态资源 → 404（不回退 index.html）
	rr := anon.get("/assets/not-exist-qa.js")
	if rr.Status != 404 {
		t.Fatalf("不存在的静态资源应返回 404，实际 %s", rr)
	}
	// index.html 不应被长缓存
	if cc := r.Header.Get("Cache-Control"); strings.Contains(strings.ToLower(cc), "max-age=31536000") || strings.Contains(cc, "immutable") {
		t.Fatalf("index.html 不应设置长缓存: %q", cc)
	}

	// 探针（无需鉴权）
	r = anon.get("/healthz")
	r.expect(t, 200)
	if strings.TrimSpace(r.text()) != "ok" {
		t.Fatalf("/healthz 响应体应为 ok，实际 %q", truncateStr(r.text(), 100))
	}
	r = anon.get("/readyz")
	r.expect(t, 200)
	var ready struct {
		Status string `json:"status"`
	}
	r.decode(t, &ready)
	if ready.Status != "ready" {
		t.Fatalf("/readyz 应返回 {\"status\":\"ready\"}，实际 %s", r)
	}

	// 静态资源与探针不得暴露内部文件
	for _, p := range []string{"/go.mod", "/.env", "/config.json", "/apivault.db", "/api/v1/../go.mod"} {
		rr := anon.get(p)
		low := strings.ToLower(rr.text())
		if strings.Contains(low, "module apivault") || strings.Contains(low, "sqlite format 3") {
			t.Fatalf("路径 %s 泄露了内部文件内容: %s", p, truncateStr(rr.text(), 200))
		}
	}
}

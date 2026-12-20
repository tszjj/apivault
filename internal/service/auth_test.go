package service

import (
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"apivault/internal/crypto"
	"apivault/internal/store"
)

func TestSetupLoginSessionLifecycle(t *testing.T) {
	e := newTestEnv(t)
	ctx := e.ctx()

	complete, err := e.svc.IsSetupComplete(ctx)
	if err != nil || complete {
		t.Fatalf("初始应未完成初始化: complete=%v err=%v", complete, err)
	}

	// 令牌错误 → 403
	wantAppErr(t, e.svc.Setup(ctx, "wrong-token", "AdminPass123!", adminCaller()), 403, "FORBIDDEN")
	// 密码策略
	wantAppErr(t, e.svc.Setup(ctx, "setup-token-123", "short1", adminCaller()), 400, "VALIDATION_ERROR")
	wantAppErr(t, e.svc.Setup(ctx, "setup-token-123", "alllettersonly", adminCaller()), 400, "VALIDATION_ERROR")
	wantAppErr(t, e.svc.Setup(ctx, "setup-token-123", "1234567890123", adminCaller()), 400, "VALIDATION_ERROR")
	wantAppErr(t, e.svc.Setup(ctx, "setup-token-123", "密码密码密码密码密码1", adminCaller()), 400, "VALIDATION_ERROR")
	// 成功初始化
	if err := e.svc.Setup(ctx, "setup-token-123", "AdminPass123!", adminCaller()); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if complete, _ := e.svc.IsSetupComplete(ctx); !complete {
		t.Fatal("初始化后应为已完成")
	}
	// 已完成 → 410
	wantAppErr(t, e.svc.Setup(ctx, "setup-token-123", "AdminPass456!", adminCaller()), 410, "GONE")

	// 登录
	_, _, err = e.svc.Login(ctx, "WrongPass123!", adminCallerIP("10.0.0.1"))
	wantAppErr(t, err, 401, "UNAUTHORIZED")
	tok, exp, err := e.svc.Login(ctx, "AdminPass123!", adminCallerIP("10.0.0.1"))
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if tok == "" || exp != "2026-12-20T22:00:00Z" {
		t.Fatalf("token=%q expiresAt=%q", tok, exp)
	}
	if err := e.svc.ValidateSession(ctx, tok); err != nil {
		t.Fatalf("ValidateSession: %v", err)
	}
	wantAppErr(t, e.svc.ValidateSession(ctx, ""), 401, "UNAUTHORIZED")
	wantAppErr(t, e.svc.ValidateSession(ctx, "bogus-token"), 401, "UNAUTHORIZED")

	// 登出（幂等）
	if err := e.svc.Logout(ctx, tok, adminCaller()); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	wantAppErr(t, e.svc.ValidateSession(ctx, tok), 401, "UNAUTHORIZED")
	if err := e.svc.Logout(ctx, tok, adminCaller()); err != nil {
		t.Fatalf("重复 Logout 应幂等: %v", err)
	}
	if err := e.svc.Logout(ctx, "", adminCaller()); err != nil {
		t.Fatalf("空 token Logout 应无错: %v", err)
	}

	// 空闲 2h 过期（滑动窗口）
	tok2, _, err := e.svc.Login(ctx, "AdminPass123!", adminCallerIP("10.0.0.2"))
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	e.clock.Advance(119 * time.Minute)
	if err := e.svc.ValidateSession(ctx, tok2); err != nil {
		t.Fatalf("空闲 119 分钟应仍有效: %v", err)
	}
	e.clock.Advance(2 * time.Hour)
	wantAppErr(t, e.svc.ValidateSession(ctx, tok2), 401, "UNAUTHORIZED")
	// 过期会话被删除后再次校验仍 401
	wantAppErr(t, e.svc.ValidateSession(ctx, tok2), 401, "UNAUTHORIZED")

	// 绝对 12h 过期：持续滑动也不能超过绝对期
	tok3, exp3, err := e.svc.Login(ctx, "AdminPass123!", adminCallerIP("10.0.0.3"))
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	wantExp := e.clock.Now().Add(12 * time.Hour).UTC().Format(time.RFC3339)
	if exp3 != wantExp {
		t.Fatalf("expiresAt=%q，期望 %q", exp3, wantExp)
	}
	for i := 0; i < 11; i++ {
		e.clock.Advance(time.Hour)
		if err := e.svc.ValidateSession(ctx, tok3); err != nil {
			t.Fatalf("第 %d 小时应有效: %v", i+1, err)
		}
	}
	e.clock.Advance(time.Hour)
	wantAppErr(t, e.svc.ValidateSession(ctx, tok3), 401, "UNAUTHORIZED")
}

// TestValidateSessionRefreshThrottle 验证会话滑动刷新为限频写：
// 距上次刷新不足 sessionRefreshThrottle 时只读不写，超过阈值才刷新 last_seen_at/expires_at。
func TestValidateSessionRefreshThrottle(t *testing.T) {
	e := newTestEnv(t)
	e.setupAdmin()
	ctx := e.ctx()

	tok, _, err := e.svc.Login(ctx, "AdminPass123!", adminCallerIP("10.0.0.9"))
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	idHash := crypto.HashCookie(tok)
	read := func() store.Session {
		t.Helper()
		sess, err := e.st.GetSession(ctx, e.st.Read(), idHash)
		if err != nil {
			t.Fatalf("GetSession: %v", err)
		}
		if sess == nil {
			t.Fatal("会话不存在")
		}
		return *sess
	}

	first := read()
	if first.LastSeenAt != first.CreatedAt {
		t.Fatalf("登录后 last_seen_at 应等于 created_at: %+v", first)
	}

	// 窗口内（< 60s）：只读不写
	e.clock.Advance(30 * time.Second)
	if err := e.svc.ValidateSession(ctx, tok); err != nil {
		t.Fatalf("ValidateSession: %v", err)
	}
	within := read()
	if within.LastSeenAt != first.LastSeenAt {
		t.Fatalf("节流窗口内不应刷新 last_seen_at: %q → %q", first.LastSeenAt, within.LastSeenAt)
	}
	if within.ExpiresAt != first.ExpiresAt {
		t.Fatalf("节流窗口内不应刷新 expires_at: %q → %q", first.ExpiresAt, within.ExpiresAt)
	}

	// 超过阈值（>= 60s）：刷新 last_seen_at 与 expires_at
	e.clock.Advance(31 * time.Second)
	if err := e.svc.ValidateSession(ctx, tok); err != nil {
		t.Fatalf("ValidateSession: %v", err)
	}
	after := read()
	if after.LastSeenAt == first.LastSeenAt {
		t.Fatalf("超过节流阈值后应刷新 last_seen_at")
	}
	if after.LastSeenAt != "2026-12-20T10:01:01Z" {
		t.Fatalf("last_seen_at=%q，期望 2026-12-20T10:01:01Z", after.LastSeenAt)
	}
	if after.ExpiresAt != "2026-12-20T12:01:01Z" {
		t.Fatalf("expires_at=%q，期望空闲 2h 滑动后的 2026-12-20T12:01:01Z", after.ExpiresAt)
	}
	// 绝对期不因滑动而延长：expires_at 恒不超过 created_at + 12h
	if after.ExpiresAt > "2026-12-20T22:00:00Z" {
		t.Fatalf("滑动刷新不得延长绝对期: %+v", after)
	}
}

func TestLoginRateLimit(t *testing.T) {
	e := newTestEnv(t)
	e.setupAdmin()
	ctx := e.ctx()

	for i := 0; i < 5; i++ {
		_, _, err := e.svc.Login(ctx, "WrongPass123!", adminCallerIP("1.1.1.1"))
		wantAppErr(t, err, 401, "UNAUTHORIZED")
	}
	// 第 6 次即使密码正确也 429
	_, _, err := e.svc.Login(ctx, "AdminPass123!", adminCallerIP("1.1.1.1"))
	wantAppErr(t, err, 429, "RATE_LIMITED")

	// 其他 IP 不受影响
	tok, _, err := e.svc.Login(ctx, "AdminPass123!", adminCallerIP("2.2.2.2"))
	if err != nil || tok == "" {
		t.Fatalf("其他 IP 应可登录: %v", err)
	}

	// 窗口（15 分钟）结束后恢复
	e.clock.Advance(15 * time.Minute)
	if _, _, err := e.svc.Login(ctx, "AdminPass123!", adminCallerIP("1.1.1.1")); err != nil {
		t.Fatalf("窗口结束后应恢复登录: %v", err)
	}

	// 登录成功清零该 IP 计数
	for i := 0; i < 4; i++ {
		_, _, _ = e.svc.Login(ctx, "WrongPass123!", adminCallerIP("3.3.3.3"))
	}
	if _, _, err := e.svc.Login(ctx, "AdminPass123!", adminCallerIP("3.3.3.3")); err != nil {
		t.Fatalf("4 次失败后正确密码应通过: %v", err)
	}
	for i := 0; i < 4; i++ {
		_, _, _ = e.svc.Login(ctx, "WrongPass123!", adminCallerIP("3.3.3.3"))
	}
	if _, _, err := e.svc.Login(ctx, "AdminPass123!", adminCallerIP("3.3.3.3")); err != nil {
		t.Fatalf("成功登录应清零计数: %v", err)
	}
}

func TestLoginRateLimitConcurrent(t *testing.T) {
	// 未初始化环境：密码哈希不存在时直接记录失败（不触发 argon2），便于并发验证互斥锁
	e := newTestEnv(t)
	ctx := e.ctx()
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _ = e.svc.Login(ctx, "whatever", adminCallerIP("9.9.9.9"))
		}()
	}
	wg.Wait()
	_, _, err := e.svc.Login(ctx, "whatever", adminCallerIP("9.9.9.9"))
	wantAppErr(t, err, 429, "RATE_LIMITED")
}

func TestChangePasswordAndSessions(t *testing.T) {
	e := newTestEnv(t)
	e.setupAdmin()
	ctx := e.ctx()

	s1, _, err := e.svc.Login(ctx, "AdminPass123!", adminCallerIP("ip1"))
	if err != nil {
		t.Fatalf("Login s1: %v", err)
	}
	s2, _, err := e.svc.Login(ctx, "AdminPass123!", adminCallerIP("ip1"))
	if err != nil {
		t.Fatalf("Login s2: %v", err)
	}

	wantAppErr(t, e.svc.ChangePassword(ctx, "", "AdminPass123!", "NewPass4567!", adminCaller()), 401, "UNAUTHORIZED")
	wantAppErr(t, e.svc.ChangePassword(ctx, s1, "WrongOld123", "NewPass4567!", adminCaller()), 400, "VALIDATION_ERROR")
	wantAppErr(t, e.svc.ChangePassword(ctx, s1, "AdminPass123!", "weak", adminCaller()), 400, "VALIDATION_ERROR")
	wantAppErr(t, e.svc.ChangePassword(ctx, "bogus-session", "AdminPass123!", "NewPass4567!", adminCaller()), 401, "UNAUTHORIZED")

	if err := e.svc.ChangePassword(ctx, s1, "AdminPass123!", "NewPass4567!", adminCaller()); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	// 当前会话保留，其他会话失效
	if err := e.svc.ValidateSession(ctx, s1); err != nil {
		t.Fatalf("当前会话应保留: %v", err)
	}
	wantAppErr(t, e.svc.ValidateSession(ctx, s2), 401, "UNAUTHORIZED")
	// 旧密码失效，新密码可登录
	_, _, err = e.svc.Login(ctx, "AdminPass123!", adminCallerIP("ip2"))
	wantAppErr(t, err, 401, "UNAUTHORIZED")
	if _, _, err := e.svc.Login(ctx, "NewPass4567!", adminCallerIP("ip2")); err != nil {
		t.Fatalf("新密码应可登录: %v", err)
	}
}

// TestAuthEventAudit 验证登录/登出/改密写认证事件审计，摘要只含 IP 与结果，绝不含密码。
func TestAuthEventAudit(t *testing.T) {
	e := newTestEnv(t)
	e.setupAdmin()
	ctx := e.ctx()

	// 登录失败 → auth.login / status=error
	_, _, err := e.svc.Login(ctx, "WrongPass123!", adminCallerIP("10.1.2.3"))
	wantAppErr(t, err, 401, "UNAUTHORIZED")
	// 登录成功 → auth.login / status=ok
	tok, _, err := e.svc.Login(ctx, "AdminPass123!", adminCallerIP("10.1.2.3"))
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	// 改密失败 → auth.password_change / status=error
	wantAppErr(t, e.svc.ChangePassword(ctx, tok, "WrongOld123", "NewPass4567!", adminCallerIP("10.1.2.3")), 400, "VALIDATION_ERROR")
	// 改密成功 → auth.password_change / status=ok
	if err := e.svc.ChangePassword(ctx, tok, "AdminPass123!", "NewPass4567!", adminCallerIP("10.1.2.3")); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	// 登出 → auth.logout / status=ok
	if err := e.svc.Logout(ctx, tok, adminCallerIP("10.1.2.3")); err != nil {
		t.Fatalf("Logout: %v", err)
	}

	if n := e.countAudit("auth.login", "error"); n != 1 {
		t.Fatalf("auth.login error 审计应为 1 条，实际 %d", n)
	}
	if n := e.countAudit("auth.login", "ok"); n != 1 {
		t.Fatalf("auth.login ok 审计应为 1 条，实际 %d", n)
	}
	if n := e.countAudit("auth.password_change", "error"); n != 1 {
		t.Fatalf("auth.password_change error 审计应为 1 条，实际 %d", n)
	}
	if n := e.countAudit("auth.password_change", "ok"); n != 1 {
		t.Fatalf("auth.password_change ok 审计应为 1 条，实际 %d", n)
	}
	if n := e.countAudit("auth.logout", "ok"); n != 1 {
		t.Fatalf("auth.logout ok 审计应为 1 条，实际 %d", n)
	}
	if n := e.countAudit("auth.setup", "ok"); n != 1 {
		t.Fatalf("auth.setup ok 审计应为 1 条，实际 %d", n)
	}

	// 摘要只含 IP 与结果：绝不含密码、密码长度或其派生特征
	for _, l := range e.auditRows() {
		if l.Action != "auth.setup" && l.Action != "auth.login" &&
			l.Action != "auth.logout" && l.Action != "auth.password_change" {
			continue
		}
		if strings.Contains(l.Summary, "AdminPass123!") || strings.Contains(l.Summary, "NewPass4567!") ||
			strings.Contains(l.Summary, "WrongPass123!") || strings.Contains(l.Summary, "WrongOld123") {
			t.Fatalf("认证事件审计摘要不得包含密码: %+v", l)
		}
		if !strings.Contains(l.Summary, "ip=10.1.2.3") && !strings.Contains(l.Summary, "ip=") {
			t.Fatalf("认证事件审计摘要应记录 IP: %+v", l)
		}
	}
}

func TestInitialAdminPasswordAndNewValidation(t *testing.T) {
	e := newTestEnv(t, func(c *Config) {
		c.SetupToken = ""
		c.InitialAdminPassword = "InitPass1234"
	})
	complete, err := e.svc.IsSetupComplete(e.ctx())
	if err != nil || !complete {
		t.Fatalf("应已完成初始化: complete=%v err=%v", complete, err)
	}
	if _, _, err := e.svc.Login(e.ctx(), "InitPass1234", adminCallerIP("1.2.3.4")); err != nil {
		t.Fatalf("初始密码应可登录: %v", err)
	}

	// SetupToken 为空时 Setup 一律 403
	e2 := newTestEnv(t, func(c *Config) { c.SetupToken = "" })
	wantAppErr(t, e2.svc.Setup(e2.ctx(), "", "AdminPass123!", adminCaller()), 403, "FORBIDDEN")
	wantAppErr(t, e2.svc.Setup(e2.ctx(), "anything", "AdminPass123!", adminCaller()), 403, "FORBIDDEN")

	// 构造校验
	if _, err := New(nil, Config{MasterKey: testKey(0x11)}); err == nil {
		t.Fatal("store 为空应报错")
	}
	if _, err := New(e.st, Config{MasterKey: []byte("short")}); err == nil {
		t.Fatal("主密钥长度错误应报错")
	}
	if _, err := New(e.st, Config{MasterKey: testKey(0x11), ExpiryWarnDays: 400}); err == nil {
		t.Fatal("expiry_warn_days 超范围应报错")
	}

	// 弱初始密码拒绝启动
	dbPath := filepath.Join(t.TempDir(), "weak.db")
	st, err := store.Open(dbPath, 2)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	if _, err := st.Migrate(e.ctx()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if _, err := New(st, Config{MasterKey: testKey(0x11), InitialAdminPassword: "weak"}); err == nil {
		t.Fatal("弱初始密码应拒绝启动")
	}
}

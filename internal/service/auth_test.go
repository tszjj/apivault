package service

import (
	"path/filepath"
	"sync"
	"testing"
	"time"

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
	wantAppErr(t, e.svc.Setup(ctx, "wrong-token", "AdminPass123!"), 403, "FORBIDDEN")
	// 密码策略
	wantAppErr(t, e.svc.Setup(ctx, "setup-token-123", "short1"), 400, "VALIDATION_ERROR")
	wantAppErr(t, e.svc.Setup(ctx, "setup-token-123", "alllettersonly"), 400, "VALIDATION_ERROR")
	wantAppErr(t, e.svc.Setup(ctx, "setup-token-123", "1234567890123"), 400, "VALIDATION_ERROR")
	wantAppErr(t, e.svc.Setup(ctx, "setup-token-123", "密码密码密码密码密码1"), 400, "VALIDATION_ERROR")
	// 成功初始化
	if err := e.svc.Setup(ctx, "setup-token-123", "AdminPass123!"); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if complete, _ := e.svc.IsSetupComplete(ctx); !complete {
		t.Fatal("初始化后应为已完成")
	}
	// 已完成 → 410
	wantAppErr(t, e.svc.Setup(ctx, "setup-token-123", "AdminPass456!"), 410, "GONE")

	// 登录
	_, _, err = e.svc.Login(ctx, "WrongPass123!", "10.0.0.1")
	wantAppErr(t, err, 401, "UNAUTHORIZED")
	tok, exp, err := e.svc.Login(ctx, "AdminPass123!", "10.0.0.1")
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
	if err := e.svc.Logout(ctx, tok); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	wantAppErr(t, e.svc.ValidateSession(ctx, tok), 401, "UNAUTHORIZED")
	if err := e.svc.Logout(ctx, tok); err != nil {
		t.Fatalf("重复 Logout 应幂等: %v", err)
	}
	if err := e.svc.Logout(ctx, ""); err != nil {
		t.Fatalf("空 token Logout 应无错: %v", err)
	}

	// 空闲 2h 过期（滑动窗口）
	tok2, _, err := e.svc.Login(ctx, "AdminPass123!", "10.0.0.2")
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
	tok3, exp3, err := e.svc.Login(ctx, "AdminPass123!", "10.0.0.3")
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

func TestLoginRateLimit(t *testing.T) {
	e := newTestEnv(t)
	e.setupAdmin()
	ctx := e.ctx()

	for i := 0; i < 5; i++ {
		_, _, err := e.svc.Login(ctx, "WrongPass123!", "1.1.1.1")
		wantAppErr(t, err, 401, "UNAUTHORIZED")
	}
	// 第 6 次即使密码正确也 429
	_, _, err := e.svc.Login(ctx, "AdminPass123!", "1.1.1.1")
	wantAppErr(t, err, 429, "RATE_LIMITED")

	// 其他 IP 不受影响
	tok, _, err := e.svc.Login(ctx, "AdminPass123!", "2.2.2.2")
	if err != nil || tok == "" {
		t.Fatalf("其他 IP 应可登录: %v", err)
	}

	// 窗口（15 分钟）结束后恢复
	e.clock.Advance(15 * time.Minute)
	if _, _, err := e.svc.Login(ctx, "AdminPass123!", "1.1.1.1"); err != nil {
		t.Fatalf("窗口结束后应恢复登录: %v", err)
	}

	// 登录成功清零该 IP 计数
	for i := 0; i < 4; i++ {
		_, _, _ = e.svc.Login(ctx, "WrongPass123!", "3.3.3.3")
	}
	if _, _, err := e.svc.Login(ctx, "AdminPass123!", "3.3.3.3"); err != nil {
		t.Fatalf("4 次失败后正确密码应通过: %v", err)
	}
	for i := 0; i < 4; i++ {
		_, _, _ = e.svc.Login(ctx, "WrongPass123!", "3.3.3.3")
	}
	if _, _, err := e.svc.Login(ctx, "AdminPass123!", "3.3.3.3"); err != nil {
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
			_, _, _ = e.svc.Login(ctx, "whatever", "9.9.9.9")
		}()
	}
	wg.Wait()
	_, _, err := e.svc.Login(ctx, "whatever", "9.9.9.9")
	wantAppErr(t, err, 429, "RATE_LIMITED")
}

func TestChangePasswordAndSessions(t *testing.T) {
	e := newTestEnv(t)
	e.setupAdmin()
	ctx := e.ctx()

	s1, _, err := e.svc.Login(ctx, "AdminPass123!", "ip1")
	if err != nil {
		t.Fatalf("Login s1: %v", err)
	}
	s2, _, err := e.svc.Login(ctx, "AdminPass123!", "ip1")
	if err != nil {
		t.Fatalf("Login s2: %v", err)
	}

	wantAppErr(t, e.svc.ChangePassword(ctx, "", "AdminPass123!", "NewPass4567!"), 401, "UNAUTHORIZED")
	wantAppErr(t, e.svc.ChangePassword(ctx, s1, "WrongOld123", "NewPass4567!"), 400, "VALIDATION_ERROR")
	wantAppErr(t, e.svc.ChangePassword(ctx, s1, "AdminPass123!", "weak"), 400, "VALIDATION_ERROR")
	wantAppErr(t, e.svc.ChangePassword(ctx, "bogus-session", "AdminPass123!", "NewPass4567!"), 401, "UNAUTHORIZED")

	if err := e.svc.ChangePassword(ctx, s1, "AdminPass123!", "NewPass4567!"); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	// 当前会话保留，其他会话失效
	if err := e.svc.ValidateSession(ctx, s1); err != nil {
		t.Fatalf("当前会话应保留: %v", err)
	}
	wantAppErr(t, e.svc.ValidateSession(ctx, s2), 401, "UNAUTHORIZED")
	// 旧密码失效，新密码可登录
	_, _, err = e.svc.Login(ctx, "AdminPass123!", "ip2")
	wantAppErr(t, err, 401, "UNAUTHORIZED")
	if _, _, err := e.svc.Login(ctx, "NewPass4567!", "ip2"); err != nil {
		t.Fatalf("新密码应可登录: %v", err)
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
	if _, _, err := e.svc.Login(e.ctx(), "InitPass1234", "1.2.3.4"); err != nil {
		t.Fatalf("初始密码应可登录: %v", err)
	}

	// SetupToken 为空时 Setup 一律 403
	e2 := newTestEnv(t, func(c *Config) { c.SetupToken = "" })
	wantAppErr(t, e2.svc.Setup(e2.ctx(), "", "AdminPass123!"), 403, "FORBIDDEN")
	wantAppErr(t, e2.svc.Setup(e2.ctx(), "anything", "AdminPass123!"), 403, "FORBIDDEN")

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

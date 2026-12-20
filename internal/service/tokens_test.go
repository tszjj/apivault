package service

import (
	"strings"
	"testing"
	"time"
)

func TestTokenLifecycle(t *testing.T) {
	e := newTestEnv(t)
	e.setupAdmin()
	ctx := e.ctx()
	c := adminCaller()

	_, _, err := e.svc.CreateToken(ctx, c, "  ")
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	_, _, err = e.svc.CreateToken(ctx, c, strings.Repeat("n", 101))
	wantAppErr(t, err, 400, "VALIDATION_ERROR")

	tk, plaintext, err := e.svc.CreateToken(ctx, c, "  agent-1  ")
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	if tk.ID == 0 || tk.Name != "agent-1" || tk.RevokedAt != nil || tk.LastUsedAt != nil || tk.AllowCredRead || tk.AllowCredWrite {
		t.Fatalf("Token 创建结果异常: %+v", tk)
	}
	if !strings.HasPrefix(plaintext, "avt_") || len(plaintext) != 47 {
		t.Fatalf("Token 明文格式异常: %q", plaintext)
	}
	if tk.TokenPrefix != plaintext[:8] {
		t.Fatalf("prefix=%q，应为明文前 8 字符", tk.TokenPrefix)
	}
	// 审计不含 Token 明文
	if e.auditContains(plaintext) || e.auditContains(plaintext[:12]) {
		t.Fatal("审计不应包含 Token 明文")
	}
	if e.countAudit("token.create", "ok") != 1 {
		t.Fatal("应写 token.create 审计")
	}

	list, err := e.svc.ListTokens(ctx, c)
	if err != nil || len(list) != 1 || list[0].ID != tk.ID {
		t.Fatalf("ListTokens: %+v err=%v", list, err)
	}

	// 校验 + last_used_at 节流
	verified, err := e.svc.VerifyMcpToken(ctx, plaintext)
	if err != nil {
		t.Fatalf("VerifyMcpToken: %v", err)
	}
	if verified.ID != tk.ID || verified.Name != "agent-1" || verified.AllowCredRead {
		t.Fatalf("校验结果异常: %+v", verified)
	}
	if verified.LastUsedAt == nil || *verified.LastUsedAt != "2026-12-20T10:00:00Z" {
		t.Fatalf("last_used_at 应更新: %+v", verified.LastUsedAt)
	}
	e.clock.Advance(5 * time.Second)
	v2, err := e.svc.VerifyMcpToken(ctx, plaintext)
	if err != nil || v2.LastUsedAt == nil || *v2.LastUsedAt != "2026-12-20T10:00:00Z" {
		t.Fatalf("10s 内不应更新 last_used_at: %+v err=%v", v2, err)
	}
	e.clock.Advance(5 * time.Second)
	v3, err := e.svc.VerifyMcpToken(ctx, plaintext)
	if err != nil || v3.LastUsedAt == nil || *v3.LastUsedAt != "2026-12-20T10:00:10Z" {
		t.Fatalf("≥10s 应更新 last_used_at: %+v err=%v", v3, err)
	}

	// 无效 Token
	for _, bad := range []string{"", "avt_short", plaintext[:8] + strings.Repeat("A", 39), "avt_zzzz" + plaintext[8:]} {
		_, err = e.svc.VerifyMcpToken(ctx, bad)
		wantAppErr(t, err, 401, "UNAUTHORIZED")
	}

	// 更新
	upd, err := e.svc.UpdateToken(ctx, c, tk.ID, TokenUpdate{Name: strPtr("  agent-renamed "), AllowCredRead: boolPtr(true)})
	if err != nil {
		t.Fatalf("UpdateToken: %v", err)
	}
	if upd.Name != "agent-renamed" || !upd.AllowCredRead || upd.AllowCredWrite {
		t.Fatalf("更新结果异常: %+v", upd)
	}
	upd, err = e.svc.UpdateToken(ctx, c, tk.ID, TokenUpdate{AllowCredWrite: boolPtr(true)})
	if err != nil || !upd.AllowCredWrite || !upd.AllowCredRead || upd.Name != "agent-renamed" {
		t.Fatalf("部分更新异常: %+v err=%v", upd, err)
	}
	// 新名称生效
	if v, err := e.svc.VerifyMcpToken(ctx, plaintext); err != nil || v.Name != "agent-renamed" || !v.AllowCredRead || !v.AllowCredWrite {
		t.Fatalf("更新后校验异常: %+v err=%v", v, err)
	}
	_, err = e.svc.UpdateToken(ctx, c, tk.ID, TokenUpdate{Name: strPtr("  ")})
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	_, err = e.svc.UpdateToken(ctx, c, 99999, TokenUpdate{Name: strPtr("x")})
	wantAppErr(t, err, 404, "NOT_FOUND")

	// 吊销（立即失效、幂等）
	if err := e.svc.RevokeToken(ctx, c, tk.ID); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	_, err = e.svc.VerifyMcpToken(ctx, plaintext)
	wantAppErr(t, err, 401, "UNAUTHORIZED")
	if err := e.svc.RevokeToken(ctx, c, tk.ID); err != nil {
		t.Fatalf("重复吊销应幂等: %v", err)
	}
	err = e.svc.RevokeToken(ctx, c, 99999)
	wantAppErr(t, err, 404, "NOT_FOUND")
	_, err = e.svc.UpdateToken(ctx, c, tk.ID, TokenUpdate{Name: strPtr("x")})
	wantAppErr(t, err, 409, "CONFLICT")

	list, _ = e.svc.ListTokens(ctx, c)
	if len(list) != 1 || list[0].RevokedAt == nil {
		t.Fatalf("吊销后列表异常: %+v", list)
	}
	for _, action := range []string{"token.create", "token.update", "token.revoke"} {
		if e.countAudit(action, "ok") == 0 {
			t.Errorf("缺少 %s 成功审计", action)
		}
		if e.countAudit(action, "error") == 0 {
			t.Errorf("缺少 %s 失败审计", action)
		}
	}
}

package service

import (
	"context"
	"strings"
	"testing"
	"time"

	"apivault/internal/crypto"
	"apivault/internal/model"
)

// credWriteCaller 返回一个开启 allow_cred_write 的 MCP 调用方。
func credWriteCaller(name string, allowWrite bool) model.Caller {
	return model.Caller{
		SourceType:     "mcp",
		Name:           name,
		TokenID:        1,
		AllowCredRead:  false,
		AllowCredWrite: allowWrite,
		RequestID:      "req-cred-1",
		IP:             "127.0.0.1",
	}
}

// TestMcpAddCredentialGateAndSemantics 验证 add_credential 的授权闸门、双值校验规则、
// 明文不回显、审计脱敏与"同名凭据允许重复"语义（与 CreateCredential 一致）。
func TestMcpAddCredentialGateAndSemantics(t *testing.T) {
	e := newTestEnv(t)
	e.setupAdmin()
	ctx := context.Background()
	admin := adminCaller()

	svc, _, err := e.svc.McpAddService(ctx, credWriteCaller("agent-noauth", false), McpAddServiceInput{Name: "Pay Gateway"})
	if err != nil {
		t.Fatalf("McpAddService: %v", err)
	}

	const first = "id-mcp-add-ABCDEFGH"
	const secret = "sk-mcp-add-credential-plaintext-987654321"

	// ---------- 授权闸门：allow_cred_write 未开启 → Forbidden ----------
	_, err = e.svc.McpAddCredential(ctx, credWriteCaller("agent-noauth", false), McpAddCredentialInput{
		Service: "Pay Gateway",
		Name:    "API Key",
		Type:    "key",
		Secret:  first,
		Secret2: secret,
	})
	ae := wantAppErr(t, err, 403, "FORBIDDEN")
	if ae.Message != CredWriteForbiddenMsg {
		t.Fatalf("Forbidden 文案应为 %q，实际 %q", CredWriteForbiddenMsg, ae.Message)
	}
	// 未授权不得落库
	detail, err := e.svc.GetService(ctx, admin, svc.ID)
	if err != nil {
		t.Fatalf("GetService: %v", err)
	}
	if len(detail.Credentials) != 0 {
		t.Fatalf("未授权调用不应产生凭据: %+v", detail.Credentials)
	}
	// 失败路径补写审计（status=error），且不含明文
	if e.countAudit("mcp.add_credential", "error") == 0 {
		t.Fatal("未授权调用应写 mcp.add_credential 失败审计")
	}
	for _, l := range e.auditRows() {
		if strings.Contains(l.Summary, secret) || strings.Contains(l.Summary, first) {
			t.Fatalf("审计泄露凭据明文: %+v", l)
		}
	}

	// ---------- 授权通过：登记成功 ----------
	caller := credWriteCaller("agent-write", true)
	cred, err := e.svc.McpAddCredential(ctx, caller, McpAddCredentialInput{
		Service: "Pay Gateway",
		Name:    "API Key",
		Type:    "key",
		Secret:  first,
		Secret2: secret,
		Notes:   "由 Agent 登记",
	})
	if err != nil {
		t.Fatalf("McpAddCredential: %v", err)
	}
	if cred.ID <= 0 || cred.ServiceID != svc.ID || cred.Type != "key" || cred.Name != "API Key" || cred.Notes != "由 Agent 登记" {
		t.Fatalf("返回凭据字段异常: %+v", cred)
	}
	if cred.Masked != crypto.MaskSecret(first) || cred.Masked2 != crypto.MaskSecret(secret) {
		t.Fatalf("双值脱敏异常: %+v", cred)
	}
	if cred.Value != "" || cred.Value2 != "" {
		t.Fatalf("返回值不应含明文: %+v", cred)
	}
	if cred.ExpiresAt != nil || cred.Expiring {
		t.Fatalf("未传 expires_at 时不应有到期时间: %+v", cred)
	}

	// 成功审计：source_type=mcp、source_name=Token 名、request_id、object_id=凭据 id，摘要中两个值均为 ***
	okLogs, _, err := e.svc.ListAudit(ctx, admin, model.AuditFilter{Action: "mcp.add_credential", PageSize: 10})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	var okRows []model.AuditLog
	for _, row := range okLogs {
		if row.Status == "ok" {
			okRows = append(okRows, row)
		}
	}
	if len(okRows) != 1 {
		t.Fatalf("应有 1 条 mcp.add_credential 成功审计，实际 %d", len(okRows))
	}
	l := okRows[0]
	if l.SourceType != "mcp" || l.SourceName != "agent-write" || l.RequestID != "req-cred-1" || l.ObjectType != "credential" || l.ObjectID != idStr(cred.ID) {
		t.Fatalf("成功审计字段异常: %+v", l)
	}
	if !strings.Contains(l.Summary, `"secret":"***"`) || !strings.Contains(l.Summary, `"secret2":"***"`) {
		t.Fatalf("审计摘要中两个 secret 应脱敏为 ***，实际 %q", l.Summary)
	}
	if strings.Contains(l.Summary, secret) || strings.Contains(l.Summary, first) {
		t.Fatalf("审计摘要泄露明文: %q", l.Summary)
	}

	// ---------- 同名凭据：与 CreateCredential 一致，允许重复 ----------
	dup, err := e.svc.McpAddCredential(ctx, caller, McpAddCredentialInput{
		Service: "Pay Gateway",
		Name:    "API Key",
		Type:    "key",
		Secret:  "id-second-000",
		Secret2: "sk-second-secret-000",
	})
	if err != nil {
		t.Fatalf("同名凭据应允许重复（与 CreateCredential 一致）: %v", err)
	}
	if dup.ID == cred.ID {
		t.Fatal("同名凭据应生成新记录")
	}
	detail, err = e.svc.GetService(ctx, admin, svc.ID)
	if err != nil {
		t.Fatalf("GetService: %v", err)
	}
	if len(detail.Credentials) != 2 {
		t.Fatalf("同名凭据允许重复后应有 2 条，实际 %d", len(detail.Credentials))
	}

	// ---------- 校验规则 ----------
	// 注：入参校验先于服务解析（与 McpAddEndpoint 一致），故"服务不存在"返回 404。
	badCases := []struct {
		name   string
		in     McpAddCredentialInput
		status int
		code   string
	}{
		{"空 service", McpAddCredentialInput{Service: "", Name: "x", Type: "key", Secret: "id", Secret2: "s"}, 400, "VALIDATION_ERROR"},
		{"服务不存在", McpAddCredentialInput{Service: "no-such-service", Name: "x", Type: "key", Secret: "id", Secret2: "s"}, 404, "NOT_FOUND"},
		{"非法 type", McpAddCredentialInput{Service: "Pay Gateway", Name: "x", Type: "token", Secret: "id", Secret2: "s"}, 400, "VALIDATION_ERROR"},
		{"空 secret2", McpAddCredentialInput{Service: "Pay Gateway", Name: "x", Type: "key", Secret: "id"}, 400, "VALIDATION_ERROR"},
		{"空 name", McpAddCredentialInput{Service: "Pay Gateway", Name: "  ", Type: "key", Secret: "id", Secret2: "s"}, 400, "VALIDATION_ERROR"},
		{"非法 expires_at", McpAddCredentialInput{Service: "Pay Gateway", Name: "x", Type: "key", Secret: "id", Secret2: "s", ExpiresAt: strPtr("not-a-time")}, 400, "VALIDATION_ERROR"},
		{"过期 expires_at", McpAddCredentialInput{Service: "Pay Gateway", Name: "x", Type: "key", Secret: "id", Secret2: "s", ExpiresAt: strPtr(e.clock.Now().Add(-time.Hour).UTC().Format(time.RFC3339))}, 400, "VALIDATION_ERROR"},
	}
	for _, bc := range badCases {
		_, err := e.svc.McpAddCredential(ctx, caller, bc.in)
		wantAppErr(t, err, bc.status, bc.code)
	}
	// 超长第二值（> 8 KiB）
	_, err = e.svc.McpAddCredential(ctx, caller, McpAddCredentialInput{
		Service: "Pay Gateway", Name: "x", Type: "key", Secret: "id", Secret2: strings.Repeat("a", 8*1024+1),
	})
	wantAppErr(t, err, 400, "VALIDATION_ERROR")

	// 非法入参不得落库
	detail, err = e.svc.GetService(ctx, admin, svc.ID)
	if err != nil {
		t.Fatalf("GetService: %v", err)
	}
	if len(detail.Credentials) != 2 {
		t.Fatalf("非法入参不应产生凭据，实际 %d 条", len(detail.Credentials))
	}

	// 第一值可选：key 可省略，bearer 也可携带第一值
	keyNoFirst, err := e.svc.McpAddCredential(ctx, caller, McpAddCredentialInput{Service: "Pay Gateway", Name: "KeyNoFirst", Type: "key", Secret2: "s"})
	if err != nil {
		t.Fatalf("McpAddCredential key without secret: %v", err)
	}
	if keyNoFirst.Masked != "" || keyNoFirst.Masked2 != crypto.MaskSecret("s") {
		t.Fatalf("key 省略第一值时脱敏异常: %+v", keyNoFirst)
	}
	bearerWithFirst, err := e.svc.McpAddCredential(ctx, caller, McpAddCredentialInput{Service: "Pay Gateway", Name: "BearerWithFirst", Type: "bearer", Secret: "id", Secret2: "s"})
	if err != nil {
		t.Fatalf("McpAddCredential bearer with secret: %v", err)
	}
	if bearerWithFirst.Masked != crypto.MaskSecret("id") || bearerWithFirst.Masked2 != crypto.MaskSecret("s") {
		t.Fatalf("bearer 携带第一值时脱敏异常: %+v", bearerWithFirst)
	}

	// ---------- 按数字 id 解析服务 + 未来到期时间 ----------
	future := e.clock.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	cred2, err := e.svc.McpAddCredential(ctx, caller, McpAddCredentialInput{
		Service:   idStr(svc.ID),
		Name:      "Bearer",
		Type:      "bearer",
		Secret2:   "br-token-value-abcdef",
		ExpiresAt: &future,
	})
	if err != nil {
		t.Fatalf("按数字 id 登记凭据: %v", err)
	}
	if cred2.ServiceID != svc.ID || cred2.ExpiresAt == nil || *cred2.ExpiresAt != future {
		t.Fatalf("按 id 登记结果异常: %+v", cred2)
	}
	if cred2.Masked != "" || cred2.Masked2 != crypto.MaskSecret("br-token-value-abcdef") {
		t.Fatalf("bearer 双值脱敏异常: %+v", cred2)
	}
}

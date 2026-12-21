package service

import (
	"encoding/json"
	"strings"
	"testing"

	"apivault/internal/crypto"
	"apivault/internal/model"
)

func TestMcpToolsIdempotencyAuditAndPlaintextSwitch(t *testing.T) {
	e := newTestEnv(t)
	e.setupAdmin()
	ctx := e.ctx()
	admin := adminCaller()

	tkNoRead, ptNoRead, err := e.svc.CreateToken(ctx, admin, "agent-noread")
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	tkRead, ptRead, err := e.svc.CreateToken(ctx, admin, "agent-read")
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	if _, err := e.svc.UpdateToken(ctx, admin, tkRead.ID, TokenUpdate{AllowCredRead: boolPtr(true)}); err != nil {
		t.Fatalf("UpdateToken: %v", err)
	}

	callerNoRead := model.Caller{SourceType: "mcp", Name: tkNoRead.Name, TokenID: tkNoRead.ID, AllowCredRead: false, RequestID: "req-1", IP: "127.0.0.1"}
	callerRead := model.Caller{SourceType: "mcp", Name: tkRead.Name, TokenID: tkRead.ID, AllowCredRead: true, RequestID: "req-2", IP: "127.0.0.1"}

	// ---------- add_service ----------
	svc, created, err := e.svc.McpAddService(ctx, callerNoRead, McpAddServiceInput{
		Name: " Weather API ", Website: "https://weather.example", Notes: "n", Tags: []string{"weather", "api"},
	})
	if err != nil || !created {
		t.Fatalf("McpAddService: created=%v err=%v", created, err)
	}
	if svc.ID == 0 || svc.Name != "Weather API" || len(svc.Tags) != 2 || svc.Tags == nil {
		t.Fatalf("add_service 结果异常: %+v", svc)
	}
	// 幂等：同名已存在 → 返回已有完整服务且不覆盖
	svc2, created2, err := e.svc.McpAddService(ctx, callerNoRead, McpAddServiceInput{Name: "weather api", Website: "https://other.example"})
	if err != nil || created2 || svc2.ID != svc.ID || svc2.Website != "https://weather.example" || len(svc2.Tags) != 2 {
		t.Fatalf("幂等返回异常: created=%v svc=%+v err=%v", created2, svc2, err)
	}
	// 校验失败 → Validation + error 审计
	_, _, err = e.svc.McpAddService(ctx, callerNoRead, McpAddServiceInput{Name: ""})
	wantAppErr(t, err, 400, "VALIDATION_ERROR")

	// ---------- add_endpoint ----------
	ep, svcName, created, err := e.svc.McpAddEndpoint(ctx, callerNoRead, McpAddEndpointInput{Service: "weather api", Name: "Get Forecast", URL: "/v1/forecast"})
	if err != nil || !created || svcName != "Weather API" || ep.Method != "GET" {
		t.Fatalf("McpAddEndpoint: ep=%+v name=%q created=%v err=%v", ep, svcName, created, err)
	}
	ep2, _, created2, err := e.svc.McpAddEndpoint(ctx, callerNoRead, McpAddEndpointInput{Service: "WEATHER API", Name: "Dup", Method: "get", URL: " /v1/forecast "})
	if err != nil || created2 || ep2.ID != ep.ID || ep2.Name != "Get Forecast" {
		t.Fatalf("add_endpoint 幂等异常: %+v created=%v err=%v", ep2, created2, err)
	}
	// service 传数字字符串 id
	ep3, svcName3, created3, err := e.svc.McpAddEndpoint(ctx, callerNoRead, McpAddEndpointInput{Service: idStr(svc.ID), Name: "Create Forecast", Method: "post", URL: "https://weather.example/v1/forecast"})
	if err != nil || !created3 || ep3.Method != "POST" || svcName3 != "Weather API" {
		t.Fatalf("按 id 添加端点异常: %+v name=%q err=%v", ep3, svcName3, err)
	}
	_, _, _, err = e.svc.McpAddEndpoint(ctx, callerNoRead, McpAddEndpointInput{Service: "no-such-service", Name: "x", URL: "/x"})
	wantAppErr(t, err, 404, "NOT_FOUND")
	_, _, _, err = e.svc.McpAddEndpoint(ctx, callerNoRead, McpAddEndpointInput{Service: "", Name: "x", URL: "/x"})
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	_, _, _, err = e.svc.McpAddEndpoint(ctx, callerNoRead, McpAddEndpointInput{Service: "weather api", Name: "x", Method: "TRACE", URL: "/x"})
	wantAppErr(t, err, 400, "VALIDATION_ERROR")

	// 管理员添加凭据
	const first = "id-mcp-ABCDEFGH"
	const secret = "sk-mcp-plaintext-secret-987654321"
	cred, err := e.svc.CreateCredential(ctx, admin, svc.ID, CredentialInput{Type: "key", Name: "api key", Secret: first, Secret2: secret})
	if err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}

	// ---------- search_apis ----------
	items, err := e.svc.McpSearch(ctx, callerNoRead, "weather", "", 0)
	if err != nil || len(items) != 1 || items[0].ID != svc.ID || items[0].Tags == nil || items[0].EndpointCount != 2 {
		t.Fatalf("McpSearch: items=%+v err=%v", items, err)
	}
	if items[0].Website != "https://weather.example" || items[0].DocsURL != "" || items[0].UpdatedAt == "" {
		t.Fatalf("McpSearch 字段异常: %+v", items[0])
	}
	if items, err = e.svc.McpSearch(ctx, callerNoRead, "", "", 0); err != nil || len(items) != 1 {
		t.Fatalf("空关键词应返回最近更新: %+v err=%v", items, err)
	}
	if items, err = e.svc.McpSearch(ctx, callerNoRead, "", "api", 1); err != nil || len(items) != 1 {
		t.Fatalf("按标签搜索: %+v err=%v", items, err)
	}
	if items, err = e.svc.McpSearch(ctx, callerNoRead, "no-match", "", 0); err != nil || len(items) != 0 {
		t.Fatalf("无匹配应返回空列表: %+v err=%v", items, err)
	}
	_, err = e.svc.McpSearch(ctx, callerNoRead, "", "", 101)
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	_, err = e.svc.McpSearch(ctx, callerNoRead, strings.Repeat("k", 101), "", 10)
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	_, err = e.svc.McpSearch(ctx, callerNoRead, "", strings.Repeat("t", 51), 10)
	wantAppErr(t, err, 400, "VALIDATION_ERROR")

	// ---------- get_api：无明文权限 ----------
	beforeNoRead := e.countAudit("mcp.get_api", "ok")
	d1, exposed1, err := e.svc.McpGetAPI(ctx, callerNoRead, nil, "  WEATHER api ")
	if err != nil || exposed1 {
		t.Fatalf("get_api 无权限: exposed=%v err=%v", exposed1, err)
	}
	if len(d1.Credentials) != 1 || d1.Credentials[0].Masked != crypto.MaskSecret(first) || d1.Credentials[0].Masked2 != crypto.MaskSecret(secret) || d1.Credentials[0].Value != "" || d1.Credentials[0].Value2 != "" || len(d1.Endpoints) != 2 {
		t.Fatalf("get_api 脱敏异常: %+v", d1)
	}
	if e.countAudit("mcp.get_api", "ok") != beforeNoRead+1 {
		t.Fatal("每次 get_api 必须写一条审计")
	}

	// ---------- get_api：有明文权限（id 优先于 name） ----------
	d2, exposed2, err := e.svc.McpGetAPI(ctx, callerRead, int64Ptr(svc.ID), "ignored-name")
	if err != nil || !exposed2 {
		t.Fatalf("get_api 有权限: exposed=%v err=%v", exposed2, err)
	}
	if len(d2.Credentials) != 1 || d2.Credentials[0].Value != first || d2.Credentials[0].Value2 != secret || d2.Credentials[0].Masked != crypto.MaskSecret(first) || d2.Credentials[0].Masked2 != crypto.MaskSecret(secret) {
		t.Fatalf("get_api 明文异常: %+v", d2.Credentials)
	}
	latest, _, _ := e.svc.ListAudit(ctx, admin, model.AuditFilter{Action: "mcp.get_api", PageSize: 1})
	if len(latest) != 1 || latest[0].Status != "ok" || latest[0].SourceType != "mcp" || latest[0].SourceName != "agent-read" || latest[0].RequestID != "req-2" {
		t.Fatalf("get_api 审计异常: %+v", latest)
	}
	if !strings.Contains(latest[0].Summary, "credential_plaintext_read=true") {
		t.Fatalf("明文读取审计缺少标记: %q", latest[0].Summary)
	}
	if strings.Contains(latest[0].Summary, secret) || strings.Contains(latest[0].Summary, first) {
		t.Fatal("审计摘要泄露凭据明文")
	}

	// 无权限调用不出现明文读取标记
	prev, _, _ := e.svc.ListAudit(ctx, admin, model.AuditFilter{Action: "mcp.get_api", PageSize: 1})
	if _, _, err := e.svc.McpGetAPI(ctx, callerNoRead, nil, "weather api"); err != nil {
		t.Fatalf("get_api: %v", err)
	}
	cur, _, _ := e.svc.ListAudit(ctx, admin, model.AuditFilter{Action: "mcp.get_api", PageSize: 1})
	if cur[0].ID == prev[0].ID || strings.Contains(cur[0].Summary, "credential_plaintext_read") {
		t.Fatalf("无权限不应标记明文读取: %+v", cur[0])
	}

	// get_api 参数/不存在
	_, _, err = e.svc.McpGetAPI(ctx, callerNoRead, nil, "")
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	_, _, err = e.svc.McpGetAPI(ctx, callerNoRead, int64Ptr(0), "")
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	_, _, err = e.svc.McpGetAPI(ctx, callerNoRead, nil, "not-exist")
	wantAppErr(t, err, 404, "NOT_FOUND")

	// ---------- list_tags ----------
	tags, err := e.svc.McpListTags(ctx, callerNoRead)
	if err != nil || len(tags) != 2 || tags[0].Tag != "api" || tags[1].Tag != "weather" || tags[0].ServiceCount != 1 {
		t.Fatalf("McpListTags: %+v err=%v", tags, err)
	}
	if _, _, err := e.svc.McpAddService(ctx, callerNoRead, McpAddServiceInput{Name: "Other API", Tags: []string{"api"}}); err != nil {
		t.Fatalf("McpAddService: %v", err)
	}
	tags, err = e.svc.McpListTags(ctx, callerNoRead)
	if err != nil || len(tags) != 2 || tags[0].Tag != "api" || tags[0].ServiceCount != 2 || tags[1].Tag != "weather" {
		t.Fatalf("McpListTags 排序异常: %+v err=%v", tags, err)
	}

	// ---------- 审计完整性 ----------
	for _, action := range []string{"mcp.search_apis", "mcp.get_api", "mcp.add_service", "mcp.add_endpoint", "mcp.list_tags"} {
		if e.countAudit(action, "ok") == 0 {
			t.Errorf("缺少 %s 成功审计", action)
		}
	}
	for _, action := range []string{"mcp.search_apis", "mcp.get_api", "mcp.add_service", "mcp.add_endpoint"} {
		if e.countAudit(action, "error") == 0 {
			t.Errorf("缺少 %s 失败审计", action)
		}
	}
	for _, l := range e.auditRows() {
		raw, _ := json.Marshal(l)
		if strings.Contains(string(raw), secret) || strings.Contains(string(raw), first) {
			t.Fatalf("审计泄露凭据明文: %s", raw)
		}
		if l.SourceType == "mcp" && l.RequestID == "" {
			t.Fatalf("mcp 审计缺少 request_id: %+v", l)
		}
		if l.Action == "mcp.get_api" && l.Status == "ok" && l.ObjectType != "service" {
			t.Fatalf("get_api 审计 object_type 异常: %+v", l)
		}
	}
	// 精确键名脱敏：keyword 保留原值，敏感键名替换为 ***
	kept := false
	for _, l := range e.auditRows() {
		if l.Action == "mcp.search_apis" && l.Status == "ok" && strings.Contains(l.Summary, `"keyword":"`) &&
			!strings.Contains(l.Summary, `"keyword":"***"`) {
			kept = true
		}
	}
	if !kept {
		t.Fatal("mcp.search_apis 摘要中 keyword 应保留原值（精确键名匹配，不再误脱敏）")
	}

	// 真实 Token 明文可校验
	if _, err := e.svc.VerifyMcpToken(ctx, ptNoRead); err != nil {
		t.Fatalf("VerifyMcpToken no-read: %v", err)
	}
	if _, err := e.svc.VerifyMcpToken(ctx, ptRead); err != nil {
		t.Fatalf("VerifyMcpToken read: %v", err)
	}
	_ = cred
}

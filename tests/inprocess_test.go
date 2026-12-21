package tests

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"apivault/internal/crypto"
	"apivault/internal/httpapi"
	"apivault/internal/mcpserver"
	"apivault/internal/model"
	"apivault/internal/service"
	"apivault/internal/store"
)

// newInProcessServer 在测试进程内装配真实的 store + service + httpapi + mcpserver，
// 通过 httptest 暴露。用途：给 internal/httpapi 与 internal/mcpserver 提供可归因的包级覆盖率
// （配合 `go test ./tests/ -coverpkg=./internal/httpapi,./internal/mcpserver -cover`）。
func newInProcessServer(t *testing.T) *testServer {
	t.Helper()
	return newInProcessServerOpts(t, testAdminPassword, "", false)
}

// newInProcessServerOpts 支持未初始化（setup token 模式）与 TrustProxy 变体。
func newInProcessServerOpts(t *testing.T, initialPassword, setupToken string, trustProxy bool) *testServer {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "apivault.db")

	st, err := store.Open(dbPath, 4)
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.Migrate(context.Background()); err != nil {
		t.Fatalf("执行迁移失败: %v", err)
	}

	key, err := crypto.ParseMasterKey(newMasterKey())
	if err != nil {
		t.Fatalf("解析主密钥失败: %v", err)
	}
	svc, err := service.New(st, service.Config{
		MasterKey:            key,
		SetupToken:           setupToken,
		InitialAdminPassword: initialPassword,
		ExpiryWarnDays:       14,
		AppVersion:           "inprocess-test",
		DBPath:               dbPath,
	})
	if err != nil {
		t.Fatalf("构造 service 失败: %v", err)
	}

	admin := httpapi.New(svc, httpapi.Config{CookieSecure: false, TrustProxy: trustProxy})
	mcpSrv := mcpserver.New(svc, mcpserver.Config{
		AllowedOrigins: []string{"https://allowed.example"},
		RateLimitRPM:   60000,
		RateLimitBurst: 5000,
		Version:        "inprocess-test",
	})
	mux := http.NewServeMux()
	mux.Handle("/mcp", mcpSrv.Handler())
	mux.Handle("/", admin.Handler())
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	// 进程内处理器通过全局 slog 输出访问日志；测试期间静默，避免污染输出。
	prevLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() { slog.SetDefault(prevLogger) })

	return &testServer{t: t, BaseURL: ts.URL, DataDir: dir, DBPath: dbPath}
}

func idPath(id int64) string { return strconv.FormatInt(id, 10) }

// TestInProcessAdminCoverage 走通管理端主要路由与错误分支（进程内装配）。
func TestInProcessAdminCoverage(t *testing.T) {
	srv := newInProcessServer(t)
	c := newClient(t, srv.BaseURL, true)

	// 探针与公开接口
	if !probeHealth(srv.BaseURL) {
		t.Fatalf("/healthz 未就绪")
	}
	c.get("/readyz").expect(t, 200)
	c.get("/api/v1/auth/status").expect(t, 200)

	// 未登录 / 登录失败 / 登录成功
	expectError(t, c.get("/api/v1/services"), 401, "UNAUTHORIZED")
	expectError(t, c.login("wrong-password-123"), 401, "UNAUTHORIZED")
	c.mustLogin(testAdminPassword)
	c.get("/api/v1/auth/me").expect(t, 200)

	// CSRF、未知路径、方法不符、非法参数
	expectError(t, c.withCSRF(false).post("/api/v1/services", map[string]any{"name": "csrf"}), 403, "FORBIDDEN")
	expectError(t, c.get("/api/v1/unknown"), 404, "NOT_FOUND")
	expectError(t, c.delete("/api/v1/services"), 405, "METHOD_NOT_ALLOWED")
	expectError(t, c.get("/api/v1/services/abc"), 400, "VALIDATION_ERROR")
	expectError(t, c.get("/api/v1/services?page=0"), 400, "VALIDATION_ERROR")
	expectError(t, c.get("/api/v1/services?page_size=101"), 400, "VALIDATION_ERROR")
	expectError(t, c.post("/api/v1/services", map[string]any{"name": ""}), 400, "VALIDATION_ERROR")

	// 主资产：服务 + 端点 + 凭据
	main := createTestService(t, c, "inproc-main-"+randSuffix(), map[string]any{"tags": []string{"a", "b"}})
	expectError(t, c.post("/api/v1/services", map[string]any{"name": main.Name}), 409, "CONFLICT")
	detail := getServiceDetail(t, c, main.ID)
	if len(detail.Tags) != 2 {
		t.Fatalf("标签数量不符: %+v", detail.Tags)
	}
	c.put("/api/v1/services/"+idPath(main.ID), map[string]any{
		"name": main.Name, "notes": "updated", "tags": []string{"a"},
	}).expect(t, 200)

	ep := c.createEndpoint(main.ID, map[string]any{"name": "list", "method": "GET", "url": "https://api.example.com/v1/items"})
	c.put("/api/v1/endpoints/"+idPath(ep.ID), map[string]any{
		"name": "list2", "method": "POST", "url": "https://api.example.com/v1/items",
	}).expect(t, 200)
	expectError(t, c.post("/api/v1/services/"+idPath(main.ID)+"/endpoints", map[string]any{
		"name": "bad", "method": "TRACE", "url": "https://api.example.com/x",
	}), 400, "VALIDATION_ERROR")

	secretID := "qa-id-" + randomHex(8)
	secret := "qa-secret-" + randomHex(8)
	cred := c.createCredential(main.ID, map[string]any{"type": "key", "name": "primary", "secret": secretID, "secret2": secret})
	if cred.Masked != maskSecret(secretID) || cred.Masked2 != maskSecret(secret) || cred.Value != "" || cred.Value2 != "" {
		t.Fatalf("凭据响应应只含两个脱敏值: %+v", cred)
	}
	rr := c.revealCredential(cred.ID).expect(t, 200)
	if rr.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("reveal 响应缺少 Cache-Control: no-store")
	}
	c.put("/api/v1/credentials/"+idPath(cred.ID), map[string]any{
		"type": "key", "name": "primary2", "secret": "", "secret2": "", "notes": "rotated",
	}).expect(t, 200)

	// 临时资产：删除链路与 404
	tmp := createTestService(t, c, "inproc-tmp-"+randSuffix(), nil)
	tmpEp := c.createEndpoint(tmp.ID, map[string]any{"name": "tmp", "method": "GET", "url": "https://api.example.com/tmp"})
	tmpCred := c.createCredential(tmp.ID, map[string]any{"type": "bearer", "name": "tmp", "secret2": "qa-secret-" + randomHex(6)})
	c.delete("/api/v1/credentials/"+idPath(tmpCred.ID)).expect(t, 200)
	c.delete("/api/v1/endpoints/"+idPath(tmpEp.ID)).expect(t, 200)
	c.delete("/api/v1/services/"+idPath(tmp.ID)).expect(t, 200)
	expectError(t, c.get("/api/v1/services/"+idPath(tmp.ID)), 404, "NOT_FOUND")

	// Token、审计、设置
	tok, plaintext, tokResp := c.createToken("inproc-agent")
	if tokResp.Header.Get("Cache-Control") != "no-store" || plaintext == "" {
		t.Fatalf("Token 创建响应不符合契约")
	}
	c.get("/api/v1/tokens").expect(t, 200)
	c.patch("/api/v1/tokens/"+idPath(tok.ID), map[string]any{
		"name": "inproc-agent-2", "allow_cred_read": true, "allow_cred_write": false,
	}).expect(t, 200)
	if logs := fetchAllAudit(t, c, "source_type=admin"); len(logs) == 0 {
		t.Fatalf("审计流水为空")
	}
	expectError(t, c.get("/api/v1/audit?source_type=bogus"), 400, "VALIDATION_ERROR")
	c.get("/api/v1/settings").expect(t, 200)
	expectError(t, c.put("/api/v1/settings", map[string]any{"expiry_warn_days": 0}), 400, "VALIDATION_ERROR")
	c.put("/api/v1/settings", map[string]any{"expiry_warn_days": 30}).expect(t, 200)

	// 导出 / 导入
	expResp := c.get("/api/v1/settings/export?include_credentials=true").expect(t, 200)
	assertNoSecrets(t, "导出", expResp.text(), secret)
	var exp model.ExportData
	expResp.decode(t, &exp)
	if len(exp.Services) == 0 {
		t.Fatalf("导出内容为空")
	}
	expectError(t, c.post("/api/v1/settings/import", map[string]any{"schemaVersion": 1}), 400, "VALIDATION_ERROR")
	var imp struct {
		Services    int `json:"services"`
		Endpoints   int `json:"endpoints"`
		Credentials int `json:"credentials"`
	}
	c.post("/api/v1/settings/import", exp).expect(t, 200).decode(t, &imp)
	if imp.Services != len(exp.Services) || imp.Endpoints == 0 || imp.Credentials == 0 {
		t.Fatalf("导入统计不符合预期: %+v", imp)
	}

	// 改密、登出、重新登录
	expectError(t, c.put("/api/v1/auth/password", map[string]any{
		"old_password": "nope-123456", "new_password": "NewPass12345",
	}), 400, "VALIDATION_ERROR")
	c.put("/api/v1/auth/password", map[string]any{
		"old_password": testAdminPassword, "new_password": "NewPass12345",
	}).expect(t, 200)
	c.post("/api/v1/auth/logout", nil).expect(t, 200)
	expectError(t, c.get("/api/v1/auth/me"), 401, "UNAUTHORIZED")
	c.mustLogin("NewPass12345")
	c.delete("/api/v1/tokens/"+idPath(tok.ID)).expect(t, 200)

	// 静态资源与 SPA 回退
	idx := c.get("/").expect(t, 200)
	if !strings.Contains(idx.Header.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatalf("首页缺少 CSP 响应头")
	}
	c.get("/assets/nope.js").expect(t, 404)
	c.get("/some/spa/route").expect(t, 200)
}

// TestInProcessSetupAndErrorPaths 覆盖初始化流程、请求体解析错误分支与各资源的错误路径。
func TestInProcessSetupAndErrorPaths(t *testing.T) {
	setupToken := "setup-" + randomHex(8)
	srv := newInProcessServerOpts(t, "", setupToken, true)
	c := newClient(t, srv.BaseURL, true)

	// 初始化状态与 setup 校验分支
	var st struct {
		SetupComplete bool `json:"setup_complete"`
	}
	c.get("/api/v1/auth/status").expect(t, 200).decode(t, &st)
	if st.SetupComplete {
		t.Fatalf("未初始化实例 setup_complete 应为 false")
	}
	expectError(t, c.post("/api/v1/auth/setup", map[string]any{"setup_token": "wrong", "password": "ValidPass123"}), 403, "FORBIDDEN")
	expectError(t, c.post("/api/v1/auth/setup", nil), 400, "VALIDATION_ERROR") // 空请求体
	expectError(t, c.post("/api/v1/auth/setup", "{"), 400, "VALIDATION_ERROR") // 非法 JSON
	expectError(t, c.post("/api/v1/auth/setup", map[string]any{"setup_token": setupToken, "password": "ValidPass123", "extra": 1}), 400, "VALIDATION_ERROR")
	expectError(t, c.post("/api/v1/auth/setup", strings.Repeat("x", (1<<20)+64)), 400, "VALIDATION_ERROR") // 超过 1 MiB
	expectError(t, c.post("/api/v1/auth/setup", map[string]any{"setup_token": setupToken, "password": "short"}), 400, "VALIDATION_ERROR")

	newPassword := "Setup" + randomHex(4) + "9a"
	c.post("/api/v1/auth/setup", map[string]any{"setup_token": setupToken, "password": newPassword}).expect(t, 200)
	expectError(t, c.post("/api/v1/auth/setup", map[string]any{"setup_token": setupToken, "password": newPassword}), 410, "GONE")

	// 登录（TrustProxy 下携带 X-Forwarded-For，覆盖 clientIP 分支）
	c.doH("POST", "/api/v1/auth/login", map[string]any{"password": newPassword}, map[string]string{"X-Forwarded-For": "203.0.113.9, 10.0.0.1"}).expect(t, 200)

	// 资源错误路径：非法 id / 不存在 / 冲突
	expectError(t, c.put("/api/v1/endpoints/abc", map[string]any{"name": "x", "method": "GET", "url": "https://x"}), 400, "VALIDATION_ERROR")
	expectError(t, c.put("/api/v1/endpoints/999999", map[string]any{"name": "x", "method": "GET", "url": "https://x"}), 404, "NOT_FOUND")
	expectError(t, c.delete("/api/v1/endpoints/999999"), 404, "NOT_FOUND")
	expectError(t, c.put("/api/v1/credentials/999999", map[string]any{"type": "key", "name": "x", "secret": "id", "secret2": "s"}), 404, "NOT_FOUND")
	expectError(t, c.delete("/api/v1/credentials/999999"), 404, "NOT_FOUND")
	expectError(t, c.post("/api/v1/credentials/999999/reveal", nil), 404, "NOT_FOUND")
	expectError(t, c.post("/api/v1/services/999999/endpoints", map[string]any{"name": "x", "method": "GET", "url": "https://x"}), 404, "NOT_FOUND")
	expectError(t, c.post("/api/v1/services/999999/credentials", map[string]any{"type": "key", "name": "x", "secret": "id", "secret2": "s"}), 404, "NOT_FOUND")
	expectError(t, c.put("/api/v1/services/999999", map[string]any{"name": "x"}), 404, "NOT_FOUND")
	expectError(t, c.delete("/api/v1/services/999999"), 404, "NOT_FOUND")
	expectError(t, c.patch("/api/v1/tokens/999999", map[string]any{"name": "x"}), 404, "NOT_FOUND")
	expectError(t, c.delete("/api/v1/tokens/999999"), 404, "NOT_FOUND")
	expectError(t, c.post("/api/v1/tokens", map[string]any{"name": ""}), 400, "VALIDATION_ERROR")

	// 已吊销 Token 不可修改
	tok, _, _ := c.createToken("revoked-agent")
	c.delete("/api/v1/tokens/"+idPath(tok.ID)).expect(t, 200)
	expectError(t, c.patch("/api/v1/tokens/"+idPath(tok.ID), map[string]any{"allow_cred_read": true}), 409, "CONFLICT")

	// 列表筛选与查询参数错误
	svc := createTestService(t, c, "filter-"+randSuffix(), map[string]any{"tags": []string{"alpha"}})
	c.get("/api/v1/services?q=filter-&tag=alpha").expect(t, 200)
	expectError(t, c.get("/api/v1/services?page=abc"), 400, "VALIDATION_ERROR")
	expectError(t, c.get("/api/v1/audit?from=not-a-time"), 400, "VALIDATION_ERROR")

	// 导出（不含凭据）与非法导入
	expResp := c.get("/api/v1/settings/export").expect(t, 200)
	var exp model.ExportData
	expResp.decode(t, &exp)
	if len(exp.Services) == 0 || len(exp.Services[0].Credentials) != 0 {
		t.Fatalf("默认导出不应包含凭据密文: %+v", exp.Services)
	}
	dup := exp
	dup.Services = append(dup.Services, dup.Services[0]) // 构造重复服务名
	expectError(t, c.post("/api/v1/settings/import", dup), 400, "VALIDATION_ERROR")

	// 静态资源方法限制
	c.post("/", nil).expect(t, 405)
	_ = svc
}

// TestInProcessMcpCoverage 走通 MCP 传输层中间件与 6 个工具的成功/失败分支（进程内装配）。
func TestInProcessMcpCoverage(t *testing.T) {
	srv := newInProcessServer(t)
	admin := newClient(t, srv.BaseURL, true)
	admin.mustLogin(testAdminPassword)
	tok, plaintext, _ := admin.createToken("inproc-mcp-" + randSuffix())

	// 传输层：401 / Origin 403 / 白名单 Origin 放行 / GET 405
	expectMCP401(t, mcpRawPOST(t, srv.BaseURL, "", nil, mcpInitBody), "缺少 Token")
	expectMCP401(t, mcpRawPOST(t, srv.BaseURL, "avt_invalid_token_value", nil, mcpInitBody), "无效 Token")
	mcpRawPOST(t, srv.BaseURL, plaintext, map[string]string{"Origin": "https://evil.example"}, mcpInitBody).expect(t, 403)
	mcpRawPOST(t, srv.BaseURL, plaintext, map[string]string{"Origin": "https://allowed.example"}, mcpInitBody).expect(t, 200)

	getReq, err := http.NewRequest(http.MethodGet, srv.BaseURL+"/mcp", nil)
	if err != nil {
		t.Fatalf("构造 GET /mcp 失败: %v", err)
	}
	getReq.Header.Set("Authorization", "Bearer "+plaintext)
	getResp, err := (&http.Client{Timeout: 15 * time.Second}).Do(getReq)
	if err != nil {
		t.Fatalf("GET /mcp 失败: %v", err)
	}
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /mcp 期望 405，实际 %d", getResp.StatusCode)
	}

	cs := connectMCP(t, srv, plaintext, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list 失败: %v", err)
	}
	if len(tools.Tools) != 6 {
		t.Fatalf("工具数量应为 6，实际 %d", len(tools.Tools))
	}

	// add_service（新建 + 幂等）
	addOut := decodeStructured[mcpAddServiceOut](t, callTool(t, cs, "add_service", map[string]any{
		"name": "mcp-inproc-" + randSuffix(), "tags": []string{"x"},
	}))
	if !addOut.Created {
		t.Fatalf("首次 add_service 应为 created=true")
	}
	again := decodeStructured[mcpAddServiceOut](t, callTool(t, cs, "add_service", map[string]any{"name": addOut.Service.Name}))
	if again.Created {
		t.Fatalf("重复 add_service 应为 created=false")
	}

	// add_endpoint（新建 + 幂等 + 服务不存在）
	epOut := decodeStructured[mcpAddEndpointOut](t, callTool(t, cs, "add_endpoint", map[string]any{
		"service": addOut.Service.Name, "name": "list", "url": "https://api.example.com/v1/items",
	}))
	if !epOut.Created {
		t.Fatalf("首次 add_endpoint 应为 created=true")
	}
	if dup := decodeStructured[mcpAddEndpointOut](t, callTool(t, cs, "add_endpoint", map[string]any{
		"service": addOut.Service.Name, "name": "list", "url": "https://api.example.com/v1/items",
	})); dup.Created {
		t.Fatalf("重复 add_endpoint 应为 created=false")
	}
	if res := callTool(t, cs, "add_endpoint", map[string]any{
		"service": "no-such-service-" + randSuffix(), "name": "x", "url": "https://api.example.com/x",
	}); !res.IsError {
		t.Fatalf("服务不存在时 add_endpoint 应返回 isError=true")
	}

	// search_apis / list_tags
	if sOut := decodeStructured[mcpSearchOut](t, callTool(t, cs, "search_apis", map[string]any{
		"keyword": addOut.Service.Name, "limit": 5,
	})); len(sOut.Items) == 0 {
		t.Fatalf("search_apis 应命中新建服务")
	}
	if tOut := decodeStructured[mcpListTagsOut](t, callTool(t, cs, "list_tags", nil)); len(tOut.Tags) == 0 {
		t.Fatalf("list_tags 应返回标签")
	}

	// get_api（默认脱敏）与错误分支
	gOut := decodeStructured[mcpGetAPIOut](t, callTool(t, cs, "get_api", map[string]any{"name": addOut.Service.Name}))
	if gOut.PlaintextExposed {
		t.Fatalf("未开启 allow_cred_read 时不应暴露明文")
	}
	for _, args := range []map[string]any{
		{"name": "no-such-service-" + randSuffix()},
		{},
	} {
		if res := callTool(t, cs, "get_api", args); !res.IsError {
			t.Fatalf("get_api 非法入参 %v 应返回 isError=true", args)
		}
	}
	if res := callTool(t, cs, "search_apis", map[string]any{"limit": 1000}); !res.IsError {
		t.Fatalf("limit 越界应返回 isError=true")
	}

	// 未知工具应为协议错误（而非工具结果）
	unknownCtx, unknownCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer unknownCancel()
	if _, err := cs.CallTool(unknownCtx, &mcp.CallToolParams{Name: "drop_database", Arguments: map[string]any{}}); err == nil {
		t.Fatalf("未知工具应返回 JSON-RPC 错误")
	}

	// add_credential：未开启 allow_cred_write 时被拒；开启后可登记凭据且不回显明文
	credID := "qa-id-" + randomHex(8)
	credSecret := "qa-secret-" + randomHex(8)
	deniedRes := callTool(t, cs, "add_credential", map[string]any{
		"service": addOut.Service.Name, "name": "agent-key", "type": "key", "secret": credID, "secret2": credSecret,
	})
	if !deniedRes.IsError {
		t.Fatalf("allow_cred_write 未开启时 add_credential 应返回 isError=true")
	}
	if !strings.Contains(toolResultText(deniedRes), "allow_cred_write") {
		t.Fatalf("add_credential 拒绝文案应说明 allow_cred_write，实际 %q", toolResultText(deniedRes))
	}
	admin.patch("/api/v1/tokens/"+idPath(tok.ID), map[string]any{"allow_cred_write": true}).expect(t, 200)
	credRes := callTool(t, cs, "add_credential", map[string]any{
		"service": addOut.Service.Name, "name": "agent-key", "type": "key", "secret": credID, "secret2": credSecret, "notes": "inproc",
	})
	credOut := decodeStructured[mcpAddCredentialOut](t, credRes)
	if credOut.Credential.ID <= 0 || credOut.Credential.Name != "agent-key" || credOut.Credential.Type != "key" {
		t.Fatalf("add_credential 返回凭据字段不符: %+v", credOut.Credential)
	}
	if credOut.Credential.Masked != maskSecret(credID) || credOut.Credential.Masked2 != maskSecret(credSecret) {
		t.Fatalf("add_credential 脱敏值应为 %q / %q，实际 %+v", maskSecret(credID), maskSecret(credSecret), credOut.Credential)
	}
	if credOut.Credential.Value != "" || credOut.Credential.Value2 != "" {
		t.Fatalf("add_credential 响应不应包含凭据明文: %+v", credOut.Credential)
	}
	assertNoSecrets(t, "add_credential 结果", toolResultText(credRes)+structuredJSON(t, credRes), credID, credSecret)
	// 非法 type / 空 secret2 / 服务不存在 → isError=true
	for _, args := range []map[string]any{
		{"service": addOut.Service.Name, "name": "x", "type": "invalid", "secret2": "s"},
		{"service": addOut.Service.Name, "name": "x", "type": "key", "secret2": ""},
		{"service": "no-such-service-" + randSuffix(), "name": "x", "type": "key", "secret2": "s"},
	} {
		if res := callTool(t, cs, "add_credential", args); !res.IsError {
			t.Fatalf("add_credential 非法入参 %v 应返回 isError=true", args)
		}
	}

	// 打开明文开关后 get_api 返回明文
	secretID2 := "qa-id-" + randomHex(8)
	secret2 := "qa-secret-" + randomHex(8)
	cred := admin.createCredential(addOut.Service.ID, map[string]any{"type": "key", "name": "k", "secret": secretID2, "secret2": secret2})
	admin.patch("/api/v1/tokens/"+idPath(tok.ID), map[string]any{"allow_cred_read": true}).expect(t, 200)
	gPlain := decodeStructured[mcpGetAPIOut](t, callTool(t, cs, "get_api", map[string]any{"id": addOut.Service.ID}))
	if !gPlain.PlaintextExposed || len(gPlain.Service.Credentials) != 2 {
		t.Fatalf("开启开关后应返回明文（cred=%+v）", cred)
	}
	foundPlain := false
	for _, c := range gPlain.Service.Credentials {
		if c.ID == cred.ID && c.Value == secretID2 && c.Value2 == secret2 {
			foundPlain = true
		}
	}
	if !foundPlain {
		t.Fatalf("开启开关后凭据明文未返回: %+v", gPlain.Service.Credentials)
	}

	// 吊销后立即 401
	admin.delete("/api/v1/tokens/"+idPath(tok.ID)).expect(t, 200)
	expectMCP401(t, mcpRawPOST(t, srv.BaseURL, plaintext, nil, mcpInitBody), "已吊销 Token")
}

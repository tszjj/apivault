package tests

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"apivault/internal/model"
)

// mcpInitBody 是原始 JSON-RPC initialize 请求体（旧版协议 2025-11-25，便于跨版本协商验证）。
const mcpInitBody = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"qa-raw-client","version":"1.0"}}}`

type (
	mcpSearchOut struct {
		Summary string                `json:"summary"`
		Items   []model.McpSearchItem `json:"items"`
	}
	mcpGetAPIOut struct {
		Summary          string        `json:"summary"`
		PlaintextExposed bool          `json:"plaintext_exposed"`
		Service          model.Service `json:"service"`
	}
	mcpAddServiceOut struct {
		Summary string        `json:"summary"`
		Created bool          `json:"created"`
		Service model.Service `json:"service"`
	}
	mcpAddEndpointOut struct {
		Summary  string         `json:"summary"`
		Created  bool           `json:"created"`
		Service  string         `json:"service"`
		Endpoint model.Endpoint `json:"endpoint"`
	}
	mcpListTagsOut struct {
		Summary string           `json:"summary"`
		Tags    []model.TagCount `json:"tags"`
	}
	mcpAddCredentialOut struct {
		Summary    string           `json:"summary"`
		Credential model.Credential `json:"credential"`
	}
)

// mcpRawPOST 直接向 /mcp 发送原始 HTTP 请求（用于 401/403/429/405 等传输层断言）。
func mcpRawPOST(t *testing.T, baseURL, token string, headers map[string]string, body string) *apiResp {
	t.Helper()
	req, err := http.NewRequest("POST", baseURL+"/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatalf("构造 /mcp 请求失败: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	hc := &http.Client{Timeout: 30 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("POST /mcp 失败: %v", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return &apiResp{Status: resp.StatusCode, Header: resp.Header.Clone(), Body: data}
}

// expectMCP401 断言 MCP 401 响应与 WWW-Authenticate: Bearer。
func expectMCP401(t *testing.T, r *apiResp, label string) {
	t.Helper()
	if r.Status != 401 {
		t.Fatalf("%s: 期望 HTTP 401，实际 %s", label, r)
	}
	if www := r.Header.Get("WWW-Authenticate"); !strings.Contains(strings.ToLower(www), "bearer") {
		t.Fatalf("%s: 401 响应应包含 WWW-Authenticate: Bearer，实际 %q", label, www)
	}
	assertNoInternalLeak(t, label, r.text())
}

type bearerTransport struct {
	token string
	base  http.RoundTripper
}

func (b *bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(clone)
}

// connectMCP 用官方 go-sdk 客户端连接 /mcp（Streamable HTTP，无状态，禁用独立 SSE）。
func connectMCP(t *testing.T, srv *testServer, token string, opts *mcp.ClientSessionOptions) *mcp.ClientSession {
	t.Helper()
	hc := &http.Client{
		Transport: &bearerTransport{token: token, base: http.DefaultTransport},
		Timeout:   60 * time.Second,
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "qa", Version: "1"}, nil)
	transport := &mcp.StreamableClientTransport{
		Endpoint:             srv.BaseURL + "/mcp",
		HTTPClient:           hc,
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cs, err := client.Connect(ctx, transport, opts)
	if err != nil {
		t.Fatalf("MCP 客户端连接 /mcp 失败: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func callTool(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("调用工具 %s 出现 JSON-RPC 协议错误: %v", name, err)
	}
	if res == nil {
		t.Fatalf("调用工具 %s 返回空结果", name)
	}
	return res
}

// toolResultText 拼接工具结果 content 中的文本。
func toolResultText(res *mcp.CallToolResult) string {
	var sb strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			sb.WriteString(tc.Text)
			sb.WriteString("\n")
		}
	}
	return sb.String()
}

// structuredJSON 返回 structuredContent 的 JSON 文本。
func structuredJSON(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	if res.StructuredContent == nil {
		t.Fatalf("工具结果缺少 structuredContent（isError=%v, text=%s）", res.IsError, toolResultText(res))
	}
	b, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("序列化 structuredContent 失败: %v", err)
	}
	return string(b)
}

// decodeStructured 将工具结果 structuredContent 解码为指定输出结构；isError=true 时直接失败。
func decodeStructured[T any](t *testing.T, res *mcp.CallToolResult) T {
	t.Helper()
	if res.IsError {
		t.Fatalf("工具返回 isError=true: %s", toolResultText(res))
	}
	raw := structuredJSON(t, res)
	var out T
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("解析 structuredContent 失败: %v；JSON=%s", err, truncateStr(raw, 800))
	}
	return out
}

// newMcpTestServer 启动一个 MCP 限流阈值很高的实例（避免常规用例触发 60 RPM 限流）。
func newMcpTestServer(t *testing.T) (*testServer, *apiClient) {
	t.Helper()
	srv := startServer(t, serverOpts{
		InitialAdminPassword: testAdminPassword,
		RateLimitRPM:         60000,
		RateLimitBurst:       5000,
	})
	c := newClient(t, srv.BaseURL, true)
	c.mustLogin(testAdminPassword)
	return srv, c
}

// TestMcpToolLoop 验证 initialize / tools/list（恰好 6 个工具）/ 6 工具业务闭环 / 幂等 / 非法入参 / 审计。
func TestMcpToolLoop(t *testing.T) {
	srv, admin := newMcpTestServer(t)
	suffix := randSuffix()
	tok, plaintext, _ := admin.createToken("qa-loop-agent-" + suffix)

	// Connect 内部完成 initialize 协商（默认使用 SDK 支持的最新无状态协议）。
	cs := connectMCP(t, srv, plaintext, nil)

	// ---- tools/list：恰好 6 个工具 ----
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	toolsRes, err := cs.ListTools(ctx, &mcp.ListToolsParams{})
	cancel()
	if err != nil {
		t.Fatalf("tools/list 失败: %v", err)
	}
	wantNames := []string{"search_apis", "get_api", "add_service", "add_endpoint", "list_tags", "add_credential"}
	gotNames := map[string]bool{}
	names := make([]string, 0, len(toolsRes.Tools))
	for _, tl := range toolsRes.Tools {
		gotNames[tl.Name] = true
		names = append(names, tl.Name)
		if strings.TrimSpace(tl.Description) == "" {
			t.Fatalf("工具 %s 缺少描述", tl.Name)
		}
		if tl.InputSchema == nil {
			t.Fatalf("工具 %s 缺少 inputSchema", tl.Name)
		}
	}
	if len(toolsRes.Tools) != len(wantNames) {
		t.Fatalf("应恰好注册 %d 个工具，实际 %d 个: %v", len(wantNames), len(toolsRes.Tools), names)
	}
	for _, n := range wantNames {
		if !gotNames[n] {
			t.Fatalf("缺少工具 %s，实际: %v", n, names)
		}
	}

	// ---- list_tags（初始为空）----
	tagsOut := decodeStructured[mcpListTagsOut](t, callTool(t, cs, "list_tags", map[string]any{}))
	if len(tagsOut.Tags) != 0 {
		t.Fatalf("初始 list_tags 应为空，实际 %+v", tagsOut.Tags)
	}
	if strings.TrimSpace(tagsOut.Summary) == "" {
		t.Fatalf("list_tags 应返回非空 summary")
	}

	// ---- add_service：创建 + 幂等 ----
	svcName := "Stripe-QA-" + suffix
	res := callTool(t, cs, "add_service", map[string]any{
		"name":        svcName,
		"website":     "https://stripe.example.com",
		"docs_url":    "https://docs.stripe.example.com/qa",
		"notes":       "支付网关（QA 测试）",
		"tags":        []string{"支付", "金融"},
		"console_url": "",
	})
	if strings.TrimSpace(toolResultText(res)) == "" {
		t.Fatalf("add_service 结果 content 应包含可读文本")
	}
	addOut := decodeStructured[mcpAddServiceOut](t, res)
	if !addOut.Created {
		t.Fatalf("首次 add_service 应返回 created=true: %+v", addOut)
	}
	if addOut.Service.ID <= 0 || addOut.Service.Name != svcName {
		t.Fatalf("add_service 返回服务不符: %+v", addOut.Service)
	}
	if len(addOut.Service.Tags) != 2 || addOut.Service.Tags[0] != "支付" || addOut.Service.Tags[1] != "金融" {
		t.Fatalf("add_service 返回标签不符: %v", addOut.Service.Tags)
	}
	if addOut.Service.Website != "https://stripe.example.com" || addOut.Service.DocsURL != "https://docs.stripe.example.com/qa" {
		t.Fatalf("add_service 返回 URL 字段不符: %+v", addOut.Service)
	}
	if addOut.Summary == "" {
		t.Fatalf("add_service 应返回非空 summary")
	}
	svcID := addOut.Service.ID

	// 幂等：同名 / 小写 / 带空白且带额外字段，均返回已有记录且不覆盖
	for _, dupName := range []string{svcName, strings.ToLower(svcName), "  " + strings.ToUpper(svcName) + "  "} {
		res = callTool(t, cs, "add_service", map[string]any{"name": dupName, "website": "https://changed.example.com", "tags": []string{"覆盖尝试"}})
		dup := decodeStructured[mcpAddServiceOut](t, res)
		if dup.Created {
			t.Fatalf("重复 add_service(%q) 应返回 created=false", dupName)
		}
		if dup.Service.ID != svcID {
			t.Fatalf("重复 add_service(%q) 应返回已有服务 %d，实际 %d", dupName, svcID, dup.Service.ID)
		}
		if dup.Service.Website != "https://stripe.example.com" {
			t.Fatalf("重复 add_service 不应覆盖已有字段，website=%q", dup.Service.Website)
		}
	}
	var lr listResp[model.Service]
	admin.get("/api/v1/services?q="+queryEscape(svcName)).expect(t, 200).decode(t, &lr)
	if lr.Total != 1 {
		t.Fatalf("幂等 add_service 不应新增数据，按名称查询 total=%d", lr.Total)
	}

	// ---- add_endpoint：创建 + 幂等 + service 传数字 id + 默认 GET ----
	epName := "创建支付"
	epURL := "https://api.stripe.example.com/v1/charges"
	res = callTool(t, cs, "add_endpoint", map[string]any{
		"service":     svcName,
		"name":        epName,
		"method":      "POST",
		"url":         epURL,
		"params_desc": "amount,currency",
		"notes":       "创建支付单",
	})
	epOut := decodeStructured[mcpAddEndpointOut](t, res)
	if !epOut.Created || epOut.Endpoint.ID <= 0 {
		t.Fatalf("首次 add_endpoint 应返回 created=true 与新端点: %+v", epOut)
	}
	if epOut.Endpoint.Method != "POST" || epOut.Endpoint.URL != epURL || epOut.Endpoint.Name != epName || epOut.Endpoint.ParamsDesc != "amount,currency" {
		t.Fatalf("add_endpoint 返回端点字段不符: %+v", epOut.Endpoint)
	}
	if epOut.Service != svcName {
		t.Fatalf("add_endpoint 返回 service 应为服务名 %q，实际 %q", svcName, epOut.Service)
	}
	epID := epOut.Endpoint.ID

	// 幂等：service 传数字字符串 id、url 带空白（幂等键为 (service_id, upper(method), trim(url))）
	res = callTool(t, cs, "add_endpoint", map[string]any{
		"service": strconv.FormatInt(svcID, 10),
		"name":    "另一个名字",
		"method":  "POST",
		"url":     "  " + epURL + "  ",
	})
	epDup := decodeStructured[mcpAddEndpointOut](t, res)
	if epDup.Created || epDup.Endpoint.ID != epID {
		t.Fatalf("重复 add_endpoint 应 created=false 且返回已有端点 %d，实际 %+v", epID, epDup)
	}
	if epDup.Service != svcName {
		t.Fatalf("重复 add_endpoint 返回 service 应为 %q，实际 %q", svcName, epDup.Service)
	}

	// method 缺省 → GET；service 用数字字符串 id
	res = callTool(t, cs, "add_endpoint", map[string]any{
		"service": strconv.FormatInt(svcID, 10),
		"name":    "查询支付",
		"url":     "/v1/charges/{id}",
	})
	epGet := decodeStructured[mcpAddEndpointOut](t, res)
	if !epGet.Created || epGet.Endpoint.Method != "GET" || epGet.Service != svcName {
		t.Fatalf("method 缺省应默认 GET，service 传数字 id 应解析为服务名: %+v", epGet)
	}

	// ---- 第二个服务用于 list_tags 排序 ----
	svc2Name := "GitHub-QA-" + suffix
	addOut2 := decodeStructured[mcpAddServiceOut](t, callTool(t, cs, "add_service", map[string]any{
		"name": svc2Name, "website": "https://github.example.com", "tags": []string{"代码", "金融"},
	}))
	if !addOut2.Created || addOut2.Service.ID == svcID {
		t.Fatalf("第二个 add_service 应创建新服务: %+v", addOut2)
	}

	// ---- list_tags：按 count DESC, tag ASC ----
	tagsOut = decodeStructured[mcpListTagsOut](t, callTool(t, cs, "list_tags", map[string]any{}))
	wantOrder := []string{"金融", "代码", "支付"}
	if len(tagsOut.Tags) != len(wantOrder) {
		t.Fatalf("list_tags 应返回 %d 个标签，实际 %+v", len(wantOrder), tagsOut.Tags)
	}
	for i, w := range wantOrder {
		if tagsOut.Tags[i].Tag != w {
			t.Fatalf("list_tags 排序应为 %v，实际 %+v", wantOrder, tagsOut.Tags)
		}
	}
	if tagsOut.Tags[0].ServiceCount != 2 || tagsOut.Tags[1].ServiceCount != 1 || tagsOut.Tags[2].ServiceCount != 1 {
		t.Fatalf("list_tags 计数不符: %+v", tagsOut.Tags)
	}

	// ---- search_apis ----
	searchOut := decodeStructured[mcpSearchOut](t, callTool(t, cs, "search_apis", map[string]any{"keyword": "stripe"}))
	if len(searchOut.Items) != 1 {
		t.Fatalf("search_apis keyword=stripe 应命中 1 条，实际 %+v", searchOut.Items)
	}
	item := searchOut.Items[0]
	if item.ID != svcID || item.Name != svcName || item.EndpointCount != 2 {
		t.Fatalf("search_apis 返回项字段不符: %+v", item)
	}
	if item.Tags == nil || len(item.Tags) != 2 || item.Tags[0] != "支付" {
		t.Fatalf("search_apis 返回项 tags 不符: %v", item.Tags)
	}
	if item.Website == "" || item.DocsURL == "" {
		t.Fatalf("search_apis 返回项 website/docs_url 不应为空: %+v", item)
	}
	mustRFC3339(t, "search item updated_at", item.UpdatedAt)
	if searchOut.Summary == "" {
		t.Fatalf("search_apis 应返回非空 summary")
	}
	// 按标签精确筛选
	searchOut = decodeStructured[mcpSearchOut](t, callTool(t, cs, "search_apis", map[string]any{"tag": "代码"}))
	if len(searchOut.Items) != 1 || searchOut.Items[0].ID != addOut2.Service.ID {
		t.Fatalf("search_apis tag=代码 应仅命中 GitHub 服务，实际 %+v", searchOut.Items)
	}
	// 空关键词无 tag：返回最近更新（共 2 条）
	searchOut = decodeStructured[mcpSearchOut](t, callTool(t, cs, "search_apis", map[string]any{}))
	if len(searchOut.Items) != 2 {
		t.Fatalf("search_apis 无参数应返回最近更新的 2 条，实际 %d 条", len(searchOut.Items))
	}
	// limit 生效
	searchOut = decodeStructured[mcpSearchOut](t, callTool(t, cs, "search_apis", map[string]any{"limit": 1}))
	if len(searchOut.Items) != 1 {
		t.Fatalf("search_apis limit=1 应返回 1 条，实际 %d 条", len(searchOut.Items))
	}
	// 按端点 URL 关键词搜索命中所属服务
	searchOut = decodeStructured[mcpSearchOut](t, callTool(t, cs, "search_apis", map[string]any{"keyword": "/v1/charges/{id}"}))
	if len(searchOut.Items) != 1 || searchOut.Items[0].ID != svcID {
		t.Fatalf("search_apis 应匹配端点 URL 命中服务 %d，实际 %+v", svcID, searchOut.Items)
	}
	// 无结果：items 为 [] 而非 null
	res = callTool(t, cs, "search_apis", map[string]any{"keyword": "绝对不存在的关键词-" + randomHex(8)})
	noHit := decodeStructured[mcpSearchOut](t, res)
	if noHit.Items == nil {
		t.Fatalf("search_apis 无结果时 items 应为 []，实际为 null（structuredContent=%s）", structuredJSON(t, res))
	}
	if len(noHit.Items) != 0 {
		t.Fatalf("search_apis 无结果应返回 0 条，实际 %d", len(noHit.Items))
	}

	// ---- get_api ----
	getOut := decodeStructured[mcpGetAPIOut](t, callTool(t, cs, "get_api", map[string]any{"name": "  " + strings.ToLower(svcName) + "  "}))
	if getOut.Service.ID != svcID || getOut.Service.Name != svcName {
		t.Fatalf("get_api 按名称（trim+不区分大小写）未命中: %+v", getOut.Service)
	}
	if getOut.PlaintextExposed {
		t.Fatalf("默认 Token 未开启凭据读取时 plaintext_exposed 应为 false")
	}
	if len(getOut.Service.Endpoints) != 2 || getOut.Service.EndpointCount != 2 {
		t.Fatalf("get_api 应返回 2 个端点，实际 len=%d count=%d", len(getOut.Service.Endpoints), getOut.Service.EndpointCount)
	}
	if getOut.Service.Endpoints[0].ID != epID || getOut.Service.Endpoints[0].ID >= getOut.Service.Endpoints[1].ID {
		t.Fatalf("get_api 端点应按 id 升序: %+v", getOut.Service.Endpoints)
	}
	if len(getOut.Service.Credentials) != 0 || getOut.Service.CredentialCount != 0 {
		t.Fatalf("该服务无凭据，get_api 不应返回凭据: %+v", getOut.Service.Credentials)
	}
	if getOut.Summary == "" {
		t.Fatalf("get_api 应返回非空 summary")
	}
	// 同时传 id 与 name 时以 id 为准
	getOut = decodeStructured[mcpGetAPIOut](t, callTool(t, cs, "get_api", map[string]any{"id": svcID, "name": "不存在的服务名-" + suffix}))
	if getOut.Service.ID != svcID {
		t.Fatalf("get_api 同时传 id 与 name 应以 id 为准，实际 %+v", getOut.Service)
	}

	// ---- 业务错误 → isError=true（非 JSON-RPC 协议错误）----
	res = callTool(t, cs, "get_api", map[string]any{"name": "未知服务-" + suffix})
	if !res.IsError {
		t.Fatalf("get_api 未知服务应返回 isError=true: %s", structuredJSON(t, res))
	}
	if text := toolResultText(res); !strings.Contains(text, "未找到") {
		t.Fatalf("get_api 未知服务错误文本应说明“未找到服务”，实际 %q", text)
	}

	// ---- 非法入参 → isError=true 且不产生部分写入 ----
	badCalls := []struct {
		tool string
		args map[string]any
	}{
		{"add_service", map[string]any{"name": ""}},
		{"add_service", map[string]any{"name": strings.Repeat("长", 101)}},
		{"add_service", map[string]any{"name": "非法URL-QA-" + suffix, "website": "ftp://bad.example.com"}},
		{"add_service", map[string]any{"name": "多标签-QA-" + suffix, "tags": manyTags(21)}},
		{"add_service", map[string]any{"name": "长标签-QA-" + suffix, "tags": []string{strings.Repeat("标", 51)}}},
		{"add_endpoint", map[string]any{"service": "服务不存在-" + suffix, "name": "x", "url": "/x"}},
		{"add_endpoint", map[string]any{"service": svcName, "name": "x", "url": "not-a-url"}},
		{"add_endpoint", map[string]any{"service": svcName, "name": "", "url": "/x"}},
		{"add_endpoint", map[string]any{"service": svcName, "name": "x", "method": "TRACE", "url": "/x"}},
		{"search_apis", map[string]any{"limit": 101}},
		{"get_api", map[string]any{}},
		{"get_api", map[string]any{"id": 999999}},
	}
	for _, bc := range badCalls {
		res := callTool(t, cs, bc.tool, bc.args)
		if !res.IsError {
			t.Fatalf("%s(%v) 应返回 isError=true，实际成功结果: %s", bc.tool, bc.args, structuredJSON(t, res))
		}
		if strings.TrimSpace(toolResultText(res)) == "" {
			t.Fatalf("%s(%v) 的 isError 结果应包含可读原因", bc.tool, bc.args)
		}
	}
	// 非法调用不应产生任何服务/端点
	var allSvc listResp[model.Service]
	admin.get("/api/v1/services?page_size=100").expect(t, 200).decode(t, &allSvc)
	if allSvc.Total != 2 {
		t.Fatalf("非法入参不应产生新服务，实际服务数 %d", allSvc.Total)
	}
	detail := getServiceDetail(t, admin, svcID)
	if detail.EndpointCount != 2 {
		t.Fatalf("非法入参不应产生新端点，实际端点数 %d", detail.EndpointCount)
	}

	// 未注册工具：按 JSON-RPC 错误（-32601）处理，而不是 isError 工具结果
	ctxU, cancelU := context.WithTimeout(context.Background(), 15*time.Second)
	unknownRes, unknownErr := cs.CallTool(ctxU, &mcp.CallToolParams{Name: "delete_service", Arguments: map[string]any{"id": 1}})
	cancelU()
	if unknownErr == nil {
		t.Fatalf("调用未注册工具 delete_service 应返回 JSON-RPC 错误，实际: %+v", unknownRes)
	}
	lowErr := strings.ToLower(unknownErr.Error())
	if !strings.Contains(lowErr, "-32601") && !strings.Contains(lowErr, "not found") && !strings.Contains(lowErr, "unknown tool") {
		t.Fatalf("未注册工具错误应为 -32601（Method not found），实际: %v", unknownErr)
	}
	// v1 不暴露 Resource / Prompt：要么返回 Method Not Found，要么返回空列表（SDK 默认行为），绝不能返回任何条目
	ctxR, cancelR := context.WithTimeout(context.Background(), 15*time.Second)
	rr, rerr := cs.ListResources(ctxR, &mcp.ListResourcesParams{})
	cancelR()
	if rerr == nil && len(rr.Resources) != 0 {
		t.Fatalf("v1 不应暴露任何 Resource，实际返回 %d 条", len(rr.Resources))
	}
	ctxP, cancelP := context.WithTimeout(context.Background(), 15*time.Second)
	pr, perr := cs.ListPrompts(ctxP, &mcp.ListPromptsParams{})
	cancelP()
	if perr == nil && len(pr.Prompts) != 0 {
		t.Fatalf("v1 不应暴露任何 Prompt，实际返回 %d 条", len(pr.Prompts))
	}

	// ---- 旧版协议版本回退协商（2025-11-25）也能调用工具 ----
	legacy := connectMCP(t, srv, plaintext, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	legacyOut := decodeStructured[mcpSearchOut](t, callTool(t, legacy, "search_apis", map[string]any{"keyword": "GitHub-QA-" + suffix}))
	if len(legacyOut.Items) != 1 || legacyOut.Items[0].ID != addOut2.Service.ID {
		t.Fatalf("2025-11-25 协议会话调用 search_apis 结果不符: %+v", legacyOut.Items)
	}

	// ---- 审计：mcp.* 记录、来源、成功/失败均留痕、不含 Token 明文 ----
	auditLogs := fetchAllAudit(t, admin, "source_type=mcp&page_size=100")
	counts := map[string]int{}
	errCount := 0
	for _, l := range auditLogs {
		if l.SourceType != "mcp" {
			t.Fatalf("source_type=mcp 筛选返回了其他来源: %+v", l)
		}
		if l.SourceName != tok.Name {
			t.Fatalf("mcp 审计 source_name 应为 Token 名 %q，实际 %q（action=%s）", tok.Name, l.SourceName, l.Action)
		}
		if l.RequestID == "" {
			t.Fatalf("mcp 审计缺少 request_id: %+v", l)
		}
		if l.Status == "error" {
			errCount++
		}
		counts[l.Action]++
	}
	for _, a := range []string{"mcp.search_apis", "mcp.add_service", "mcp.add_endpoint", "mcp.get_api", "mcp.list_tags"} {
		if counts[a] == 0 {
			t.Fatalf("缺少 %s 审计记录，现有统计: %v", a, counts)
		}
	}
	if errCount == 0 {
		t.Fatalf("失败的 MCP 工具调用应留下 status=error 审计，实际统计: %v", counts)
	}
	assertNoSecrets(t, "审计接口响应", auditRawAll(t, admin), plaintext)

	// ---- last_used_at 在成功鉴权后更新 ----
	var tl struct {
		Items []model.Token `json:"items"`
	}
	admin.get("/api/v1/tokens").expect(t, 200).decode(t, &tl)
	foundLastUsed := false
	for _, it := range tl.Items {
		if it.ID == tok.ID {
			if it.LastUsedAt == nil {
				t.Fatalf("MCP 调用后 Token.last_used_at 应更新")
			}
			mustRFC3339(t, "last_used_at", *it.LastUsedAt)
			foundLastUsed = true
		}
	}
	if !foundLastUsed {
		t.Fatalf("Token 列表中未找到 %d", tok.ID)
	}
}

// TestMcpPlaintextToggle 验证 allow_cred_read 明文开关（默认脱敏 → PATCH 打开 → 关闭）、审计标记与不泄露。
func TestMcpPlaintextToggle(t *testing.T) {
	srv, admin := newMcpTestServer(t)
	suffix := randSuffix()
	svcName := "明文开关-QA-" + suffix
	svc := createTestService(t, admin, svcName, map[string]any{"tags": []string{"明文测试"}})
	secretID := "qa-id-mcp-" + randomHex(12)
	secret := "qa-secret-mcp-" + randomHex(12)
	cred := admin.createCredential(svc.ID, map[string]any{"type": "key", "name": "API Key", "secret": secretID, "secret2": secret, "notes": "mcp 明文测试"})
	tok, plaintext, _ := admin.createToken("qa-toggle-agent-" + suffix)

	cs := connectMCP(t, srv, plaintext, nil)
	getAPI := func() mcpGetAPIOut {
		t.Helper()
		return decodeStructured[mcpGetAPIOut](t, callTool(t, cs, "get_api", map[string]any{"name": svcName}))
	}

	// 1) 默认 allow_cred_read=false：无明文、plaintext_exposed=false
	out := getAPI()
	if out.PlaintextExposed {
		t.Fatalf("allow_cred_read=false 时 plaintext_exposed 应为 false")
	}
	if out.Service.ID != svc.ID || len(out.Service.Credentials) != 1 {
		t.Fatalf("get_api 应返回 1 条凭据: %+v", out.Service.Credentials)
	}
	c0 := out.Service.Credentials[0]
	if c0.ID != cred.ID || c0.Value != "" || c0.Value2 != "" {
		t.Fatalf("allow_cred_read=false 时不应返回凭据明文: %+v", c0)
	}
	if c0.Masked != maskSecret(secretID) || c0.Masked2 != maskSecret(secret) {
		t.Fatalf("allow_cred_read=false 时脱敏值应为 %q / %q，实际 %+v", maskSecret(secretID), maskSecret(secret), c0)
	}
	// search_apis 无论如何不返回凭据信息
	sRes := callTool(t, cs, "search_apis", map[string]any{"keyword": svcName})
	assertNoSecrets(t, "search_apis 结果", toolResultText(sRes)+structuredJSON(t, sRes), secretID, secret)

	// 2) PATCH 打开 allow_cred_read=true：返回明文
	admin.patch(fmt.Sprintf("/api/v1/tokens/%d", tok.ID), map[string]any{"allow_cred_read": true}).expect(t, 200)
	out = getAPI()
	if !out.PlaintextExposed {
		t.Fatalf("PATCH allow_cred_read=true 后 plaintext_exposed 应为 true")
	}
	if len(out.Service.Credentials) != 1 {
		t.Fatalf("get_api 应返回 1 条凭据: %+v", out.Service.Credentials)
	}
	c1 := out.Service.Credentials[0]
	if c1.Value != secretID || c1.Value2 != secret {
		t.Fatalf("allow_cred_read=true 时 value/value2 应为明文: %+v", c1)
	}
	if c1.Masked != maskSecret(secretID) || c1.Masked2 != maskSecret(secret) {
		t.Fatalf("明文读取时 masked/masked2 仍应保持脱敏值: %+v", c1)
	}
	// 显式按 id 读取：structuredContent 中应包含明文 value（明文仅由允许读取的 Token 显式获取）
	res := callTool(t, cs, "get_api", map[string]any{"id": svc.ID})
	if raw := structuredJSON(t, res); !strings.Contains(raw, secret) {
		t.Fatalf("allow_cred_read=true 时 structuredContent 应包含明文 value")
	}
	if strings.TrimSpace(toolResultText(res)) == "" {
		t.Fatalf("get_api 结果 content 应包含可读摘要文本")
	}

	// 3) 再关闭：不再返回明文
	admin.patch(fmt.Sprintf("/api/v1/tokens/%d", tok.ID), map[string]any{"allow_cred_read": false}).expect(t, 200)
	out = getAPI()
	if out.PlaintextExposed || out.Service.Credentials[0].Value != "" || out.Service.Credentials[0].Value2 != "" {
		t.Fatalf("关闭 allow_cred_read 后 get_api 不应再返回明文: %+v", out)
	}

	// 4) 审计：4 次 mcp.get_api 均有记录；明文读取记录包含 credential_plaintext_read 标记；不含明文
	logs := fetchAllAudit(t, admin, "source_type=mcp&source_name="+queryEscape(tok.Name)+"&page_size=100")
	getCount := 0
	plainFlag := 0
	var summaries []string
	actions := map[string]int{}
	for _, l := range logs {
		actions[l.Action]++
		if l.Action == "mcp.get_api" {
			getCount++
			summaries = append(summaries, fmt.Sprintf("[%s] %s", l.Status, l.Summary))
			if l.Status == "ok" && strings.Contains(l.Summary, "credential_plaintext_read") {
				plainFlag++
			}
		}
	}
	if getCount != 4 {
		t.Fatalf("应有 4 条 mcp.get_api 审计，实际 %d（actions=%v）", getCount, actions)
	}
	if plainFlag == 0 {
		t.Fatalf("打开凭据明文读取的 get_api 审计摘要应包含 credential_plaintext_read 标记（技术需求 §7.5），实际摘要: %v", summaries)
	}
	if actions["mcp.search_apis"] == 0 {
		t.Fatalf("缺少 mcp.search_apis 审计，actions=%v", actions)
	}
	assertNoSecrets(t, "审计接口响应", auditRawAll(t, admin), secretID, secret)
	assertNoSecrets(t, "服务日志", srv.LogText(), secretID, secret, plaintext)
}

// TestMcpAddCredential 验证第 6 个 MCP 工具 add_credential：
// allow_cred_write 授权闸门（关闭→拒绝且不产生数据，开启→可登记）、
// 响应与审计均不含凭据明文、服务详情脱敏正确、allow_cred_read 明文读开关联动、非法入参不落库。
func TestMcpAddCredential(t *testing.T) {
	srv, admin := newMcpTestServer(t)
	suffix := randSuffix()
	svcName := "凭据登记-QA-" + suffix
	svc := createTestService(t, admin, svcName, nil)
	secretID := "qa-id-addcred-" + randomHex(12)
	secret := "qa-secret-addcred-" + randomHex(12)
	tok, plaintext, _ := admin.createToken("qa-addcred-agent-" + suffix)

	cs := connectMCP(t, srv, plaintext, nil)

	// 1) allow_cred_write=0（默认）：调用被拒（isError=true），且不产生任何凭据
	res := callTool(t, cs, "add_credential", map[string]any{
		"service": svcName,
		"name":    "Agent API Key",
		"type":    "key",
		"secret":  secretID,
		"secret2": secret,
	})
	if !res.IsError {
		t.Fatalf("allow_cred_write 未开启时 add_credential 应返回 isError=true: %s", structuredJSON(t, res))
	}
	if text := toolResultText(res); !strings.Contains(text, "allow_cred_write") {
		t.Fatalf("add_credential 拒绝文案应说明 allow_cred_write 未开启，实际 %q", text)
	}
	detail := getServiceDetail(t, admin, svc.ID)
	if len(detail.Credentials) != 0 || detail.CredentialCount != 0 {
		t.Fatalf("未授权调用不应产生凭据: %+v", detail.Credentials)
	}

	// 2) PATCH 打开 allow_cred_write=true：调用成功，返回脱敏值且响应不含明文
	admin.patch(fmt.Sprintf("/api/v1/tokens/%d", tok.ID), map[string]any{"allow_cred_write": true}).expect(t, 200)
	res = callTool(t, cs, "add_credential", map[string]any{
		"service": svcName,
		"name":    "Agent API Key",
		"type":    "key",
		"secret":  secretID,
		"secret2": secret,
		"notes":   "由 Agent 登记",
	})
	if res.IsError {
		t.Fatalf("开启 allow_cred_write 后 add_credential 应成功: %s", toolResultText(res))
	}
	out := decodeStructured[mcpAddCredentialOut](t, res)
	if out.Credential.ID <= 0 || out.Credential.Name != "Agent API Key" || out.Credential.Type != "key" {
		t.Fatalf("add_credential 返回凭据字段不符: %+v", out.Credential)
	}
	if out.Credential.Masked != maskSecret(secretID) || out.Credential.Masked2 != maskSecret(secret) {
		t.Fatalf("add_credential 脱敏值应为 %q / %q，实际 %+v", maskSecret(secretID), maskSecret(secret), out.Credential)
	}
	if out.Credential.Value != "" || out.Credential.Value2 != "" {
		t.Fatalf("add_credential 响应不应包含凭据明文: %+v", out.Credential)
	}
	if out.Summary == "" {
		t.Fatalf("add_credential 应返回非空 summary")
	}
	rawResp := toolResultText(res) + structuredJSON(t, res)
	assertNoSecrets(t, "add_credential 响应", rawResp, secretID, secret)
	credID := out.Credential.ID

	// 3) 服务详情：masked 正确、value 为空（管理端不返回明文）
	detail = getServiceDetail(t, admin, svc.ID)
	if len(detail.Credentials) != 1 || detail.CredentialCount != 1 {
		t.Fatalf("服务详情应含 1 条凭据: %+v", detail.Credentials)
	}
	got := detail.Credentials[0]
	if got.ID != credID || got.Name != "Agent API Key" || got.Type != "key" || got.Notes != "由 Agent 登记" {
		t.Fatalf("服务详情中的凭据字段不符: %+v", got)
	}
	if got.Masked != maskSecret(secretID) || got.Masked2 != maskSecret(secret) {
		t.Fatalf("服务详情脱敏值应为 %q / %q，实际 %+v", maskSecret(secretID), maskSecret(secret), got)
	}
	if got.Value != "" || got.Value2 != "" {
		t.Fatalf("服务详情不应返回凭据明文: %+v", got)
	}

	// 4) 审计：存在 mcp.add_credential 记录，且审计全文不含明文 secret
	logs := fetchAllAudit(t, admin, "source_type=mcp&action=mcp.add_credential&page_size=100")
	if len(logs) == 0 {
		t.Fatalf("缺少 mcp.add_credential 审计")
	}
	sawOK := false
	for _, l := range logs {
		if l.SourceName != tok.Name {
			t.Fatalf("mcp.add_credential 审计 source_name 应为 Token 名 %q，实际 %q", tok.Name, l.SourceName)
		}
		if l.RequestID == "" {
			t.Fatalf("mcp.add_credential 审计缺少 request_id: %+v", l)
		}
		if l.Status == "ok" {
			sawOK = true
			if !strings.Contains(l.Summary, `"secret":"***"`) || !strings.Contains(l.Summary, `"secret2":"***"`) {
				t.Fatalf("mcp.add_credential 审计摘要中两个值都应脱敏为 ***，实际 %q", l.Summary)
			}
		}
	}
	if !sawOK {
		t.Fatalf("缺少 mcp.add_credential 成功审计: %+v", logs)
	}
	assertNoSecrets(t, "审计接口响应", auditRawAll(t, admin), secretID, secret)
	assertNoSecrets(t, "服务日志", srv.LogText(), secretID, secret, plaintext)

	// 5) allow_cred_read=1 时 get_api 返回该凭据明文；关闭后不再返回明文
	admin.patch(fmt.Sprintf("/api/v1/tokens/%d", tok.ID), map[string]any{"allow_cred_read": true}).expect(t, 200)
	getOut := decodeStructured[mcpGetAPIOut](t, callTool(t, cs, "get_api", map[string]any{"name": svcName}))
	if !getOut.PlaintextExposed || len(getOut.Service.Credentials) != 1 {
		t.Fatalf("allow_cred_read=true 时 get_api 应返回 1 条凭据明文: %+v", getOut)
	}
	if getOut.Service.Credentials[0].Value != secretID || getOut.Service.Credentials[0].Value2 != secret {
		t.Fatalf("allow_cred_read=true 时凭据 value/value2 应为明文")
	}
	if getOut.Service.Credentials[0].Masked != maskSecret(secretID) || getOut.Service.Credentials[0].Masked2 != maskSecret(secret) {
		t.Fatalf("明文读取时 masked/masked2 仍应保持脱敏值")
	}
	admin.patch(fmt.Sprintf("/api/v1/tokens/%d", tok.ID), map[string]any{"allow_cred_read": false}).expect(t, 200)
	getOut = decodeStructured[mcpGetAPIOut](t, callTool(t, cs, "get_api", map[string]any{"name": svcName}))
	if getOut.PlaintextExposed || getOut.Service.Credentials[0].Value != "" || getOut.Service.Credentials[0].Value2 != "" {
		t.Fatalf("关闭 allow_cred_read 后 get_api 不应再返回明文: %+v", getOut)
	}

	// 6) 非法入参：非法 type / 空 secret2 / 不存在的服务 → 均 isError=true 且不产生数据
	badCalls := []map[string]any{
		{"service": svcName, "name": "非法类型", "type": "invalid-type", "secret2": "s"},
		{"service": svcName, "name": "空第二值", "type": "key", "secret2": ""},
		{"service": "不存在的服务-" + suffix, "name": "x", "type": "key", "secret2": "s"},
	}
	for _, args := range badCalls {
		badRes := callTool(t, cs, "add_credential", args)
		if !badRes.IsError {
			t.Fatalf("add_credential(%v) 应返回 isError=true，实际成功: %s", args, structuredJSON(t, badRes))
		}
		if strings.TrimSpace(toolResultText(badRes)) == "" {
			t.Fatalf("add_credential(%v) 的 isError 结果应包含可读原因", args)
		}
	}
	detail = getServiceDetail(t, admin, svc.ID)
	if len(detail.Credentials) != 1 {
		t.Fatalf("非法入参不应产生新凭据，实际 %d 条", len(detail.Credentials))
	}
	assertNoSecrets(t, "审计接口响应", auditRawAll(t, admin), secretID, secret)
}

// TestMcpAuthAndOrigin 验证 MCP 401（缺失/格式错误/无效/吊销）、Origin 拒绝、GET 405 与 mcp.auth 审计。
func TestMcpAuthAndOrigin(t *testing.T) {
	srv, admin := newAdminTestServer(t)
	tok, plaintext, _ := admin.createToken("qa-auth-agent-" + randSuffix())

	// 缺失 Authorization → 401
	expectMCP401(t, mcpRawPOST(t, srv.BaseURL, "", nil, mcpInitBody), "缺少 Authorization")
	// 非 Bearer 方案 → 401
	expectMCP401(t, mcpRawPOST(t, srv.BaseURL, "", map[string]string{"Authorization": "Basic dXNlcjpwYXNz"}, mcpInitBody), "Basic 方案")
	// Bearer 后为空 → 401
	expectMCP401(t, mcpRawPOST(t, srv.BaseURL, "", map[string]string{"Authorization": "Bearer "}, mcpInitBody), "空 Bearer")
	// 无效 Token → 401
	expectMCP401(t, mcpRawPOST(t, srv.BaseURL, "avt_invalid_"+randomHex(24), nil, mcpInitBody), "无效 Token")

	// 有效 Token：initialize 成功
	r := mcpRawPOST(t, srv.BaseURL, plaintext, nil, mcpInitBody)
	r.expect(t, 200)
	if !strings.Contains(string(r.Body), `"result"`) {
		t.Fatalf("initialize 响应应包含 JSON-RPC result: %s", r)
	}
	if rid := r.Header.Get("X-Request-Id"); len(rid) != 16 || !isHexString(rid) {
		t.Fatalf("MCP 响应应带 16 位 hex X-Request-Id，实际 %q", rid)
	}

	// Origin 校验：未配置白名单时拒绝任何带 Origin 的请求（403 JSON）
	for _, origin := range []string{"http://evil.example", srv.BaseURL, "null", "https://claude.ai"} {
		r = mcpRawPOST(t, srv.BaseURL, plaintext, map[string]string{"Origin": origin}, mcpInitBody)
		expectError(t, r, 403, "")
	}
	// 带 Origin 且 Token 无效也应 403（Origin 校验先于鉴权）
	r = mcpRawPOST(t, srv.BaseURL, "avt_invalid_"+randomHex(8), map[string]string{"Origin": "http://evil.example"}, mcpInitBody)
	expectError(t, r, 403, "")

	// GET /mcp → 405（不提供长连接 SSE）
	getReq, err := http.NewRequest("GET", srv.BaseURL+"/mcp", nil)
	if err != nil {
		t.Fatalf("构造 GET /mcp 失败: %v", err)
	}
	getReq.Header.Set("Authorization", "Bearer "+plaintext)
	getReq.Header.Set("Accept", "text/event-stream")
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(getReq)
	if err != nil {
		t.Fatalf("GET /mcp 请求失败: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 405 {
		t.Fatalf("GET /mcp 应返回 405，实际 %d", resp.StatusCode)
	}

	// 认证失败写入 mcp.auth 审计：source_type=mcp、status=error、source_name 为空、不含 Token 内容
	// 注意：鉴权失败审计按客户端 IP 采样（60s 窗口内同 IP 只写 1 条），故此处断言存在即可。
	logs := fetchAllAudit(t, admin, "action=mcp.auth&page_size=100")
	if len(logs) < 1 {
		t.Fatalf("认证失败应写入 mcp.auth 审计，实际 %d 条", len(logs))
	}
	for _, l := range logs {
		if l.Status != "error" {
			t.Fatalf("mcp.auth 审计 status 应为 error: %+v", l)
		}
		if l.SourceType != "mcp" {
			t.Fatalf("mcp.auth 审计 source_type 应为 mcp: %+v", l)
		}
		if l.SourceName != "" {
			t.Fatalf("认证失败时 mcp.auth 审计 source_name 应为空: %+v", l)
		}
	}
	auditRaw := auditRawAll(t, admin)
	for _, needle := range []string{plaintext, "avt_invalid_", "dXNlcjpwYXNz"} {
		if strings.Contains(auditRaw, needle) {
			t.Fatalf("审计中不应出现认证凭据/Token 内容")
		}
	}

	// 吊销后立即 401
	admin.delete(fmt.Sprintf("/api/v1/tokens/%d", tok.ID)).expect(t, 200)
	expectMCP401(t, mcpRawPOST(t, srv.BaseURL, plaintext, nil, mcpInitBody), "吊销后的 Token")
}

// TestMcpOriginAllowlist 验证白名单配置（逗号分隔、去空白/尾部斜杠）与精确匹配。
func TestMcpOriginAllowlist(t *testing.T) {
	srv := startServer(t, serverOpts{
		InitialAdminPassword: testAdminPassword,
		AllowedOrigins:       []string{"https://claude.ai", " http://localhost:3000/ "},
		RateLimitRPM:         60000,
		RateLimitBurst:       5000,
	})
	admin := newClient(t, srv.BaseURL, true)
	admin.mustLogin(testAdminPassword)
	_, plaintext, _ := admin.createToken("qa-origin-agent-" + randSuffix())

	// 白名单内（含末尾斜杠差异）→ 放行
	for _, origin := range []string{"https://claude.ai", "http://localhost:3000", "http://localhost:3000/"} {
		r := mcpRawPOST(t, srv.BaseURL, plaintext, map[string]string{"Origin": origin}, mcpInitBody)
		if r.Status != 200 {
			t.Fatalf("白名单 Origin %q 应放行，实际 %s", origin, r)
		}
	}
	// 白名单外 → 403
	for _, origin := range []string{"https://evil.example", "http://localhost:3001", "https://claude.ai.evil.example", "http://claude.ai", "https://claude.ai/extra"} {
		r := mcpRawPOST(t, srv.BaseURL, plaintext, map[string]string{"Origin": origin}, mcpInitBody)
		expectError(t, r, 403, "")
	}
	// 不带 Origin 的非浏览器客户端放行
	mcpRawPOST(t, srv.BaseURL, plaintext, nil, mcpInitBody).expect(t, 200)
}

// TestMcpRateLimit 验证按 Token 令牌桶限流：burst=1 时第 2 次起 429 + Retry-After，且不波及其他 Token。
func TestMcpRateLimit(t *testing.T) {
	srv := startServer(t, serverOpts{
		InitialAdminPassword: testAdminPassword,
		RateLimitRPM:         1,
		RateLimitBurst:       1,
	})
	admin := newClient(t, srv.BaseURL, true)
	admin.mustLogin(testAdminPassword)
	_, plaintext1, _ := admin.createToken("qa-rl-agent-1-" + randSuffix())
	_, plaintext2, _ := admin.createToken("qa-rl-agent-2-" + randSuffix())

	// 第 1 次消耗唯一令牌 → 200
	mcpRawPOST(t, srv.BaseURL, plaintext1, nil, mcpInitBody).expect(t, 200)
	// 第 2、3 次 → 429 + Retry-After
	for i := 0; i < 2; i++ {
		r := mcpRawPOST(t, srv.BaseURL, plaintext1, nil, mcpInitBody)
		if r.Status != 429 {
			t.Fatalf("第 %d 次超额请求应返回 429，实际 %s", i+2, r)
		}
		ra := strings.TrimSpace(r.Header.Get("Retry-After"))
		if ra == "" {
			t.Fatalf("429 响应应包含 Retry-After 头")
		}
		if _, err := strconv.Atoi(ra); err != nil {
			t.Fatalf("Retry-After 应为秒数，实际 %q", ra)
		}
		assertNoInternalLeak(t, "MCP 429 响应", r.text())
	}
	// 限流按 Token 独立：另一个 Token 的首次请求仍放行
	mcpRawPOST(t, srv.BaseURL, plaintext2, nil, mcpInitBody).expect(t, 200)
	// 被限流的 Token 仍然 429
	r := mcpRawPOST(t, srv.BaseURL, plaintext1, nil, mcpInitBody)
	if r.Status != 429 {
		t.Fatalf("持续超额请求应保持 429，实际 %s", r)
	}
}

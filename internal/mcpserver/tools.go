package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"apivault/internal/apperr"
	"apivault/internal/model"
	"apivault/internal/service"
)

// 说明：
//   - 入参结构体与显式 JSON Schema 配合使用：SDK 在进入处理器前按 Schema 校验（含 additionalProperties=false 拒绝未知字段、
//     必填项、长度/范围/枚举与 default 填充），校验失败自动返回 isError:true 的工具结果；
//   - 处理器内再对业务层约束做一次防御性校验，保证错误信息可读；
//   - 业务错误（service 返回的 *apperr.Error）通过处理器返回 error 映射为 isError:true 的工具结果，
//     而不是 JSON-RPC 协议错误；未注册工具由 SDK 返回 -32601。

const searchAPIsSchema = `{
  "type": "object",
  "properties": {
    "keyword": {"type": "string", "maxLength": 100, "description": "匹配服务名、备注、官网/文档、标签、端点名与URL"},
    "tag": {"type": "string", "maxLength": 50, "description": "按标签精确过滤"},
    "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20, "description": "返回条数上限，默认 20"}
  },
  "additionalProperties": false
}`

type searchAPIsInput struct {
	Keyword string `json:"keyword,omitempty"`
	Tag     string `json:"tag,omitempty"`
	Limit   int    `json:"limit,omitempty"`
}

type searchAPIsOutput struct {
	Summary string                `json:"summary"`
	Items   []model.McpSearchItem `json:"items"`
}

const getAPISchema = `{
  "type": "object",
  "properties": {
    "id": {"type": "integer", "minimum": 1, "description": "服务 ID（与 name 同时提供时以 id 为准）"},
    "name": {"type": "string", "maxLength": 100, "description": "服务名（去首尾空白、不区分大小写）"}
  },
  "additionalProperties": false
}`

type getAPIInput struct {
	ID   *int64 `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

type getAPIOutput struct {
	Summary          string         `json:"summary"`
	PlaintextExposed bool           `json:"plaintext_exposed"`
	Service          *model.Service `json:"service"`
}

const addServiceSchema = `{
  "type": "object",
  "properties": {
    "name": {"type": "string", "minLength": 1, "maxLength": 100, "description": "服务名称（去首尾空白后 1-100 字符，按名称判重，不区分大小写）"},
    "website": {"type": "string", "maxLength": 2048, "description": "官网地址，非空时须以 http:// 或 https:// 开头"},
    "console_url": {"type": "string", "maxLength": 2048, "description": "控制台地址，非空时须以 http:// 或 https:// 开头"},
    "docs_url": {"type": "string", "maxLength": 2048, "description": "文档地址，非空时须以 http:// 或 https:// 开头"},
    "notes": {"type": "string", "maxLength": 4000, "description": "备注说明"},
    "tags": {"type": "array", "maxItems": 20, "items": {"type": "string", "maxLength": 50}, "description": "标签列表，最多 20 个，每个 1-50 字符"}
  },
  "required": ["name"],
  "additionalProperties": false
}`

type addServiceInput struct {
	Name       string   `json:"name"`
	Website    string   `json:"website,omitempty"`
	ConsoleURL string   `json:"console_url,omitempty"`
	DocsURL    string   `json:"docs_url,omitempty"`
	Notes      string   `json:"notes,omitempty"`
	Tags       []string `json:"tags,omitempty"`
}

type addServiceOutput struct {
	Summary string         `json:"summary"`
	Created bool           `json:"created"`
	Service *model.Service `json:"service"`
}

const addEndpointSchema = `{
  "type": "object",
  "properties": {
    "service": {"type": "string", "minLength": 1, "maxLength": 100, "description": "所属服务名（也可传数字字符串 id），服务必须已存在"},
    "name": {"type": "string", "minLength": 1, "maxLength": 100, "description": "端点名称"},
    "method": {"type": "string", "enum": ["GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS"], "default": "GET", "description": "HTTP 方法，默认 GET"},
    "url": {"type": "string", "minLength": 1, "maxLength": 2048, "description": "端点 URL，须以 http://、https:// 或 / 开头"},
    "params_desc": {"type": "string", "maxLength": 4000, "description": "参数说明"},
    "notes": {"type": "string", "maxLength": 4000, "description": "备注说明"}
  },
  "required": ["service", "name", "url"],
  "additionalProperties": false
}`

type addEndpointInput struct {
	Service    string `json:"service"`
	Name       string `json:"name"`
	Method     string `json:"method,omitempty"`
	URL        string `json:"url"`
	ParamsDesc string `json:"params_desc,omitempty"`
	Notes      string `json:"notes,omitempty"`
}

type addEndpointOutput struct {
	Summary  string          `json:"summary"`
	Created  bool            `json:"created"`
	Service  string          `json:"service"`
	Endpoint *model.Endpoint `json:"endpoint"`
}

const listTagsSchema = `{"type": "object", "properties": {}, "additionalProperties": false}`

type listTagsInput struct{}

type listTagsOutput struct {
	Summary string           `json:"summary"`
	Tags    []model.TagCount `json:"tags"`
}

const addCredentialSchema = `{
  "type": "object",
  "properties": {
    "service": {"type": "string", "minLength": 1, "maxLength": 100, "description": "所属服务名（也可传数字字符串形式的服务 ID），服务必须已存在"},
    "name": {"type": "string", "minLength": 1, "maxLength": 100, "description": "凭据名称"},
    "type": {"type": "string", "enum": ["key", "bearer", "basic"], "description": "凭据类型：key（SecretId + API Key）/bearer（Token）/basic（用户名 + 密码）"},
    "secret": {"type": "string", "maxLength": 8192, "description": "第一值（可选）：key 可为 SecretId，basic 可为用户名，bearer 也可携带标识；留空则不保存第一值"},
    "secret2": {"type": "string", "minLength": 1, "maxLength": 8192, "description": "第二值：key 为 API Key，basic 为密码，bearer 为 Token；必填，服务端加密落库"},
    "notes": {"type": "string", "maxLength": 4000, "description": "备注说明"},
    "expires_at": {"type": ["string", "null"], "description": "到期时间（RFC3339），可空"}
  },
  "required": ["service", "name", "type", "secret2"],
  "additionalProperties": false
}`

type addCredentialInput struct {
	Service   string  `json:"service"`
	Name      string  `json:"name"`
	Type      string  `json:"type"`
	Secret    string  `json:"secret,omitempty"`
	Secret2   string  `json:"secret2"`
	Notes     string  `json:"notes,omitempty"`
	ExpiresAt *string `json:"expires_at,omitempty"`
}

type addCredentialOutput struct {
	Summary    string            `json:"summary"`
	Credential *model.Credential `json:"credential"`
}

// registerTools 注册 v1 的 6 个只增与查工具。
func (s *Server) registerTools() {
	mcp.AddTool(s.mcpServer, &mcp.Tool{
		Name: "search_apis",
		Description: "搜索 API 服务资产（只读）。keyword 模糊匹配服务名、备注、官网/文档地址、标签、端点名与端点 URL；" +
			"tag 按标签精确过滤；两者均可省略，此时返回最近更新的服务；不返回任何凭据信息。" +
			`示例：{"keyword":"支付","limit":10}；{"tag":"internal"}；{}。`,
		InputSchema: json.RawMessage(searchAPIsSchema),
	}, s.handleSearchAPIs)

	mcp.AddTool(s.mcpServer, &mcp.Tool{
		Name: "get_api",
		Description: "获取指定 API 服务的详情（只读），返回服务字段、标签、端点列表与凭据列表（默认脱敏）。" +
			"id 与 name 至少提供一个，同时提供时以 id 为准；name 去首尾空白、不区分大小写；" +
			"凭据明文仅在调用方 Token 开启 allow_cred_read 时返回。" +
			`示例：{"id":12} 或 {"name":"支付网关"}。`,
		InputSchema: json.RawMessage(getAPISchema),
	}, s.handleGetAPI)

	mcp.AddTool(s.mcpServer, &mcp.Tool{
		Name: "add_service",
		Description: "登记一个新的 API 服务（幂等）。按服务名（去首尾空白、不区分大小写）判重：已存在则返回已有记录且 created=false，不覆盖。" +
			"name 必填（1-100 字符）；website/console_url/docs_url 可空，非空时须以 http:// 或 https:// 开头；" +
			"tags 最多 20 个，每个 1-50 字符。" +
			`示例：{"name":"支付网关","website":"https://pay.example.com","tags":["支付","内部"]}。`,
		InputSchema: json.RawMessage(addServiceSchema),
	}, s.handleAddService)

	mcp.AddTool(s.mcpServer, &mcp.Tool{
		Name: "add_endpoint",
		Description: "为已存在的 API 服务登记一个端点（幂等）。service 可填服务名或数字字符串形式的服务 ID，不会自动创建服务；" +
			"method 默认 GET，可选 GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS；按 (服务, method, url) 判重，已存在则返回已有端点且 created=false。" +
			`示例：{"service":"支付网关","name":"创建订单","method":"POST","url":"/api/v1/orders","params_desc":"body: {amount, currency}"}。`,
		InputSchema: json.RawMessage(addEndpointSchema),
	}, s.handleAddEndpoint)

	mcp.AddTool(s.mcpServer, &mcp.Tool{
		Name:        "list_tags",
		Description: "列出全部标签及每个标签关联的服务数量（只读），按服务数量降序、同数量按标签字母序。无参数。示例：{}。",
		InputSchema: json.RawMessage(listTagsSchema),
	}, s.handleListTags)

	mcp.AddTool(s.mcpServer, &mcp.Tool{
		Name: "add_credential",
		Description: "为已存在的 API 服务登记一条凭据（只增）。需要调用方 Token 已开启 allow_cred_write（默认关闭，未开启时返回错误）。" +
			"service 可填服务名或数字字符串形式的服务 ID，不会自动创建服务；type 只能是 key/bearer/basic；" +
			"secret 为第一值（可选，key 可为 SecretId，basic 可为用户名，bearer 也可携带标识；留空则不保存），secret2 为第二值（key 为 API Key，basic 为密码，bearer 为 Token，必填）。" +
			"两个值都在服务端加密落库，响应只回显脱敏值 masked/masked2，不回显明文；expires_at 可空（RFC3339，须晚于当前时间）。" +
			`示例：{"service":"腾讯云","name":"生产密钥","type":"key","secret":"SecretId","secret2":"SecretKey"}；{"service":"支付网关","name":"Basic 账号","type":"basic","secret":"user","secret2":"pass"}；{"service":"支付网关","name":"访问令牌","type":"bearer","secret":"可选标识","secret2":"Token"}`,
		InputSchema: json.RawMessage(addCredentialSchema),
	}, s.handleAddCredential)

	// 契约要求未注册工具按 JSON-RPC -32601（Method Not Found）处理；
	// SDK v1.9.1 对未知工具默认返回 -32602（Invalid Params），这里在接收中间件中做一次映射。
	s.mcpServer.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			res, err := next(ctx, method, req)
			if err != nil && method == "tools/call" {
				var je *jsonrpc.Error
				if errors.As(err, &je) && je.Code == jsonrpc.CodeInvalidParams && strings.HasPrefix(je.Message, `unknown tool "`) {
					return res, &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: je.Message, Data: je.Data}
				}
			}
			return res, err
		}
	})
}

// textResult 构造 content 为简短中文摘要的工具结果；structuredContent 由 SDK 根据输出结构体自动填充。
func textResult(summary string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: summary}},
	}
}

// toolError 把 service 层错误映射为可读的工具错误（由 SDK 包装为 isError:true 的结果）；非业务错误统一为“服务器内部错误”并记录日志。
func toolError(op string, err error) error {
	if ae, ok := apperr.As(err); ok {
		if ae.HTTPStatus >= http.StatusInternalServerError {
			slog.Error("MCP 工具执行失败", "tool", op, "code", ae.Code, "error", err)
		}
		msg := strings.TrimSpace(ae.Message)
		if msg == "" {
			msg = "操作失败"
		}
		return errors.New(msg)
	}
	slog.Error("MCP 工具执行失败", "tool", op, "error", err)
	return errors.New("服务器内部错误")
}

func runeLen(s string) int { return utf8.RuneCountInString(s) }

func validMethod(m string) bool {
	switch m {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
		return true
	}
	return false
}

// ---------- 工具处理器 ----------

func (s *Server) handleSearchAPIs(ctx context.Context, _ *mcp.CallToolRequest, in searchAPIsInput) (*mcp.CallToolResult, searchAPIsOutput, error) {
	var zero searchAPIsOutput
	caller, ok := callerFromContext(ctx)
	if !ok {
		return nil, zero, errors.New("未认证的调用")
	}
	keyword := strings.TrimSpace(in.Keyword)
	tag := strings.TrimSpace(in.Tag)
	if runeLen(keyword) > 100 {
		return nil, zero, errors.New("keyword 长度不能超过 100 个字符")
	}
	if runeLen(tag) > 50 {
		return nil, zero, errors.New("tag 长度不能超过 50 个字符")
	}
	limit := in.Limit
	if limit == 0 {
		limit = 20
	}
	if limit < 1 || limit > 100 {
		return nil, zero, errors.New("limit 取值范围为 1-100")
	}

	items, err := s.svc.McpSearch(ctx, caller, keyword, tag, limit)
	if err != nil {
		return nil, zero, toolError("search_apis", err)
	}
	if items == nil {
		items = []model.McpSearchItem{}
	}
	out := searchAPIsOutput{
		Summary: fmt.Sprintf("共找到 %d 个服务", len(items)),
		Items:   items,
	}
	return textResult(out.Summary), out, nil
}

func (s *Server) handleGetAPI(ctx context.Context, _ *mcp.CallToolRequest, in getAPIInput) (*mcp.CallToolResult, getAPIOutput, error) {
	var zero getAPIOutput
	caller, ok := callerFromContext(ctx)
	if !ok {
		return nil, zero, errors.New("未认证的调用")
	}

	var (
		idPtr *int64
		name  string
	)
	if in.ID != nil {
		if *in.ID < 1 {
			return nil, zero, errors.New("id 必须为正整数")
		}
		id := *in.ID
		idPtr = &id
	} else {
		name = strings.TrimSpace(in.Name)
		if name == "" {
			return nil, zero, errors.New("必须提供 id 或 name 之一")
		}
		if runeLen(name) > 100 {
			return nil, zero, errors.New("name 长度不能超过 100 个字符")
		}
	}

	svcOut, plaintextExposed, err := s.svc.McpGetAPI(ctx, caller, idPtr, name)
	if err != nil {
		if ae, ok := apperr.As(err); ok && (ae.Code == "NOT_FOUND" || ae.HTTPStatus == http.StatusNotFound) {
			return nil, zero, errors.New("未找到服务")
		}
		return nil, zero, toolError("get_api", err)
	}
	if svcOut == nil {
		slog.Error("MCP 工具 get_api 返回空服务", "request_id", caller.RequestID)
		return nil, zero, errors.New("服务器内部错误")
	}

	summary := fmt.Sprintf("已获取服务「%s」详情，共 %d 个端点、%d 条凭据", svcOut.Name, len(svcOut.Endpoints), len(svcOut.Credentials))
	if plaintextExposed {
		summary += "（已按 Token 权限返回凭据明文，请妥善处理）"
	}
	out := getAPIOutput{
		Summary:          summary,
		PlaintextExposed: plaintextExposed,
		Service:          svcOut,
	}
	return textResult(out.Summary), out, nil
}

func (s *Server) handleAddService(ctx context.Context, _ *mcp.CallToolRequest, in addServiceInput) (*mcp.CallToolResult, addServiceOutput, error) {
	var zero addServiceOutput
	caller, ok := callerFromContext(ctx)
	if !ok {
		return nil, zero, errors.New("未认证的调用")
	}

	name := strings.TrimSpace(in.Name)
	if n := runeLen(name); n < 1 || n > 100 {
		return nil, zero, errors.New("name 长度须为 1-100 个字符")
	}
	if runeLen(strings.TrimSpace(in.Website)) > 2048 {
		return nil, zero, errors.New("website 长度不能超过 2048 个字符")
	}
	if runeLen(strings.TrimSpace(in.ConsoleURL)) > 2048 {
		return nil, zero, errors.New("console_url 长度不能超过 2048 个字符")
	}
	if runeLen(strings.TrimSpace(in.DocsURL)) > 2048 {
		return nil, zero, errors.New("docs_url 长度不能超过 2048 个字符")
	}
	if runeLen(in.Notes) > 4000 {
		return nil, zero, errors.New("notes 长度不能超过 4000 个字符")
	}
	if len(in.Tags) > 20 {
		return nil, zero, errors.New("tags 最多 20 个")
	}
	for _, t := range in.Tags {
		if n := runeLen(strings.TrimSpace(t)); n < 1 || n > 50 {
			return nil, zero, errors.New("每个标签长度须为 1-50 个字符")
		}
	}

	svcOut, created, err := s.svc.McpAddService(ctx, caller, service.McpAddServiceInput{
		Name:       name,
		Website:    in.Website,
		ConsoleURL: in.ConsoleURL,
		DocsURL:    in.DocsURL,
		Notes:      in.Notes,
		Tags:       in.Tags,
	})
	if err != nil {
		return nil, zero, toolError("add_service", err)
	}
	if svcOut == nil {
		slog.Error("MCP 工具 add_service 返回空服务", "request_id", caller.RequestID)
		return nil, zero, errors.New("服务器内部错误")
	}

	summary := "服务已创建：" + svcOut.Name
	if !created {
		summary = "服务已存在：" + svcOut.Name
	}
	out := addServiceOutput{Summary: summary, Created: created, Service: svcOut}
	return textResult(out.Summary), out, nil
}

func (s *Server) handleAddEndpoint(ctx context.Context, _ *mcp.CallToolRequest, in addEndpointInput) (*mcp.CallToolResult, addEndpointOutput, error) {
	var zero addEndpointOutput
	caller, ok := callerFromContext(ctx)
	if !ok {
		return nil, zero, errors.New("未认证的调用")
	}

	svcRef := strings.TrimSpace(in.Service)
	if n := runeLen(svcRef); n < 1 || n > 100 {
		return nil, zero, errors.New("service 长度须为 1-100 个字符（服务名或数字字符串 id）")
	}
	name := strings.TrimSpace(in.Name)
	if n := runeLen(name); n < 1 || n > 100 {
		return nil, zero, errors.New("name 长度须为 1-100 个字符")
	}
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		method = "GET"
	}
	if !validMethod(method) {
		return nil, zero, errors.New("method 必须为 GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS 之一")
	}
	rawURL := strings.TrimSpace(in.URL)
	if n := runeLen(rawURL); n < 1 || n > 2048 {
		return nil, zero, errors.New("url 长度须为 1-2048 个字符")
	}
	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") && !strings.HasPrefix(rawURL, "/") {
		return nil, zero, errors.New("url 必须以 http://、https:// 或 / 开头")
	}
	if runeLen(in.ParamsDesc) > 4000 {
		return nil, zero, errors.New("params_desc 长度不能超过 4000 个字符")
	}
	if runeLen(in.Notes) > 4000 {
		return nil, zero, errors.New("notes 长度不能超过 4000 个字符")
	}

	ep, serviceName, created, err := s.svc.McpAddEndpoint(ctx, caller, service.McpAddEndpointInput{
		Service:    svcRef,
		Name:       name,
		Method:     method,
		URL:        rawURL,
		ParamsDesc: in.ParamsDesc,
		Notes:      in.Notes,
	})
	if err != nil {
		return nil, zero, toolError("add_endpoint", err)
	}
	if ep == nil {
		slog.Error("MCP 工具 add_endpoint 返回空端点", "request_id", caller.RequestID)
		return nil, zero, errors.New("服务器内部错误")
	}

	summary := fmt.Sprintf("端点已创建：%s %s（服务「%s」）", ep.Method, ep.URL, serviceName)
	if !created {
		summary = fmt.Sprintf("端点已存在：%s %s（服务「%s」）", ep.Method, ep.URL, serviceName)
	}
	out := addEndpointOutput{Summary: summary, Created: created, Service: serviceName, Endpoint: ep}
	return textResult(out.Summary), out, nil
}

func (s *Server) handleListTags(ctx context.Context, _ *mcp.CallToolRequest, _ listTagsInput) (*mcp.CallToolResult, listTagsOutput, error) {
	var zero listTagsOutput
	caller, ok := callerFromContext(ctx)
	if !ok {
		return nil, zero, errors.New("未认证的调用")
	}

	tags, err := s.svc.McpListTags(ctx, caller)
	if err != nil {
		return nil, zero, toolError("list_tags", err)
	}
	if tags == nil {
		tags = []model.TagCount{}
	}
	out := listTagsOutput{
		Summary: fmt.Sprintf("共 %d 个标签", len(tags)),
		Tags:    tags,
	}
	return textResult(out.Summary), out, nil
}

// handleAddCredential 登记凭据：授权闸门在 service 层（c.AllowCredWrite），此处做防御性入参校验。
// 业务错误（含 Forbidden / NotFound）统一映射为 isError:true 的工具结果，文案可读且不含明文。
func (s *Server) handleAddCredential(ctx context.Context, _ *mcp.CallToolRequest, in addCredentialInput) (*mcp.CallToolResult, addCredentialOutput, error) {
	var zero addCredentialOutput
	caller, ok := callerFromContext(ctx)
	if !ok {
		return nil, zero, errors.New("未认证的调用")
	}

	svcRef := strings.TrimSpace(in.Service)
	if n := runeLen(svcRef); n < 1 || n > 100 {
		return nil, zero, errors.New("service 长度须为 1-100 个字符（服务名或数字字符串 id）")
	}
	name := strings.TrimSpace(in.Name)
	if n := runeLen(name); n < 1 || n > 100 {
		return nil, zero, errors.New("name 长度须为 1-100 个字符")
	}
	credType := strings.ToLower(strings.TrimSpace(in.Type))
	switch credType {
	case "key", "bearer", "basic":
	default:
		return nil, zero, errors.New("type 必须为 key/bearer/basic 之一")
	}
	if in.Secret2 == "" {
		return nil, zero, errors.New("secret2 不能为空")
	}
	if len(in.Secret2) > 8*1024 {
		return nil, zero, errors.New("secret2 长度不能超过 8 KiB")
	}
	if len(in.Secret) > 8*1024 {
		return nil, zero, errors.New("secret 长度不能超过 8 KiB")
	}
	if runeLen(in.Notes) > 4000 {
		return nil, zero, errors.New("notes 长度不能超过 4000 个字符")
	}
	var expiresAt *string
	if in.ExpiresAt != nil {
		v := strings.TrimSpace(*in.ExpiresAt)
		if v != "" {
			if _, err := time.Parse(time.RFC3339, v); err != nil {
				return nil, zero, errors.New("expires_at 须为合法的 RFC3339 时间")
			}
			expiresAt = &v
		}
	}

	cred, err := s.svc.McpAddCredential(ctx, caller, service.McpAddCredentialInput{
		Service:   svcRef,
		Name:      name,
		Type:      credType,
		Secret:    in.Secret,
		Secret2:   in.Secret2,
		Notes:     in.Notes,
		ExpiresAt: expiresAt,
	})
	if err != nil {
		// 业务错误（含 Forbidden「该 Token 未获授权登记凭据（allow_cred_write 未开启）」与 NotFound「未找到服务」）
		// 由 toolError 映射为可读文案；非业务错误统一为「服务器内部错误」，不泄露内部细节。
		return nil, zero, toolError("add_credential", err)
	}
	if cred == nil {
		slog.Error("MCP 工具 add_credential 返回空凭据", "request_id", caller.RequestID)
		return nil, zero, errors.New("服务器内部错误")
	}

	masked := cred.Masked2
	if cred.Masked != "" {
		masked = cred.Masked + " / " + masked
	}
	summary := fmt.Sprintf("凭据已登记：%s（类型 %s，脱敏值 %s）", cred.Name, cred.Type, masked)
	out := addCredentialOutput{Summary: summary, Credential: cred}
	return textResult(out.Summary), out, nil
}

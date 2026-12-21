package service

// ServiceInput 是新建/更新服务的输入。
type ServiceInput struct {
	Name       string   `json:"name"`
	Website    string   `json:"website"`
	ConsoleURL string   `json:"console_url"`
	DocsURL    string   `json:"docs_url"`
	Notes      string   `json:"notes"`
	Tags       []string `json:"tags"`
}

// EndpointInput 是新建/更新端点的输入。
type EndpointInput struct {
	Name       string `json:"name"`
	Method     string `json:"method"`
	URL        string `json:"url"`
	ParamsDesc string `json:"params_desc"`
	Notes      string `json:"notes"`
}

// CredentialInput 是新建/更新凭据的输入。
// Secret 为第一值（SecretId / 用户名），Secret2 为第二值（API Key / 密码 / Token，创建时必填）。
// 第一值对所有类型均可选，不做非空校验；更新时对应值留空表示保留原密文。
type CredentialInput struct {
	Type      string  `json:"type"`
	Name      string  `json:"name"`
	Secret    string  `json:"secret"`
	Secret2   string  `json:"secret2"`
	ExpiresAt *string `json:"expires_at"`
	Notes     string  `json:"notes"`
}

// TokenUpdate 是 PATCH Token 的输入（字段为 nil 表示不修改）。
type TokenUpdate struct {
	Name           *string `json:"name"`
	AllowCredRead  *bool   `json:"allow_cred_read"`
	AllowCredWrite *bool   `json:"allow_cred_write"`
}

// DeleteResult 是删除服务的级联影响统计。
type DeleteResult struct {
	Endpoints   int `json:"endpoints_deleted"`
	Credentials int `json:"credentials_deleted"`
}

// ImportResult 是导入结果统计。
type ImportResult struct {
	Services    int `json:"services"`
	Endpoints   int `json:"endpoints"`
	Credentials int `json:"credentials"`
}

// McpAddServiceInput 是 MCP add_service 工具入参。
type McpAddServiceInput struct {
	Name       string   `json:"name"`
	Website    string   `json:"website"`
	ConsoleURL string   `json:"console_url"`
	DocsURL    string   `json:"docs_url"`
	Notes      string   `json:"notes"`
	Tags       []string `json:"tags"`
}

// McpAddEndpointInput 是 MCP add_endpoint 工具入参。
type McpAddEndpointInput struct {
	Service    string `json:"service"`
	Name       string `json:"name"`
	Method     string `json:"method"`
	URL        string `json:"url"`
	ParamsDesc string `json:"params_desc"`
	Notes      string `json:"notes"`
}

// McpAddCredentialInput 是 MCP add_credential 工具入参。
// Secret 为第一值，所有类型均可留空；Secret2 为第二值，所有类型必填。
// 明文仅在服务层内加密落库，绝不回显。
type McpAddCredentialInput struct {
	Service   string  `json:"service"` // 必填：服务名或数字 id
	Name      string  `json:"name"`    // 必填：凭据名称
	Type      string  `json:"type"`    // 必填：key|bearer|basic
	Secret    string  `json:"secret"`  // 第一值（可选）：SecretId / 用户名等标识
	Secret2   string  `json:"secret2"` // 第二值：API Key / 密码 / Token，必填
	Notes     string  `json:"notes"`
	ExpiresAt *string `json:"expires_at"` // 可空
}

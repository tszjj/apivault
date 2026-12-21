package model

// Service 是 API 服务资产。列表场景不填充 Endpoints/Credentials。
type Service struct {
	ID              int64        `json:"id"`
	Name            string       `json:"name"`
	Website         string       `json:"website"`
	ConsoleURL      string       `json:"console_url"`
	DocsURL         string       `json:"docs_url"`
	Notes           string       `json:"notes"`
	Tags            []string     `json:"tags"`
	CreatedAt       string       `json:"created_at"`
	UpdatedAt       string       `json:"updated_at"`
	EndpointCount   int          `json:"endpoint_count"`
	CredentialCount int          `json:"credential_count"`
	Expiring        bool         `json:"expiring"`
	Endpoints       []Endpoint   `json:"endpoints,omitempty"`
	Credentials     []Credential `json:"credentials,omitempty"`
}

type Endpoint struct {
	ID         int64  `json:"id"`
	ServiceID  int64  `json:"service_id,omitempty"`
	Name       string `json:"name"`
	Method     string `json:"method"`
	URL        string `json:"url"`
	ParamsDesc string `json:"params_desc"`
	Notes      string `json:"notes"`
	CreatedAt  string `json:"created_at"`
	UpdatedAt  string `json:"updated_at"`
}

// Credential 对外永不包含密文与 nonce。
// 第一值（secret）：SecretId / 用户名；第二值（secret2）：API Key / 密码 / Token。
// Value/Value2 仅在 MCP 允许读取明文时填充。
type Credential struct {
	ID        int64   `json:"id"`
	ServiceID int64   `json:"service_id,omitempty"`
	Type      string  `json:"type"`
	Name      string  `json:"name"`
	ExpiresAt *string `json:"expires_at"`
	Expiring  bool    `json:"expiring"`
	Notes     string  `json:"notes"`
	Masked    string  `json:"masked,omitempty"`
	Masked2   string  `json:"masked2,omitempty"`
	Value     string  `json:"value,omitempty"`
	Value2    string  `json:"value2,omitempty"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
}

// Token 是 MCP 接入令牌，对外不包含哈希。
type Token struct {
	ID             int64   `json:"id"`
	Name           string  `json:"name"`
	TokenPrefix    string  `json:"token_prefix"`
	AllowCredRead  bool    `json:"allow_cred_read"`
	AllowCredWrite bool    `json:"allow_cred_write"`
	CreatedAt      string  `json:"created_at"`
	LastUsedAt     *string `json:"last_used_at"`
	RevokedAt      *string `json:"revoked_at"`
}

type AuditLog struct {
	ID         int64  `json:"id"`
	TS         string `json:"ts"`
	SourceType string `json:"source_type"`
	SourceName string `json:"source_name"`
	Action     string `json:"action"`
	ObjectType string `json:"object_type"`
	ObjectID   string `json:"object_id"`
	Summary    string `json:"summary"`
	Status     string `json:"status"`
	DurationMS int64  `json:"duration_ms"`
	RequestID  string `json:"request_id"`
}

type AuditFilter struct {
	From       string
	To         string
	SourceType string
	SourceName string
	Action     string
	Page       int
	PageSize   int
}

type Settings struct {
	ExpiryWarnDays int    `json:"expiry_warn_days"`
	DBPath         string `json:"db_path"`
	SchemaVersion  int    `json:"schema_version"`
	AppVersion     string `json:"app_version"`
}

// Caller 描述一次调用的来源，用于审计与权限判断。
type Caller struct {
	SourceType     string // "admin" | "mcp"
	Name           string // "admin" 或 Token 名称
	TokenID        int64
	AllowCredRead  bool
	AllowCredWrite bool // MCP add_credential 的唯一授权闸门（默认关闭）
	RequestID      string
	IP             string
}

type TagCount struct {
	Tag          string `json:"tag"`
	ServiceCount int    `json:"service_count"`
}

type McpSearchItem struct {
	ID            int64    `json:"id"`
	Name          string   `json:"name"`
	Tags          []string `json:"tags"`
	Website       string   `json:"website"`
	DocsURL       string   `json:"docs_url"`
	EndpointCount int      `json:"endpoint_count"`
	UpdatedAt     string   `json:"updated_at"`
}

// ---------- 导入导出（字段沿用技术需求 §4.4 的 camelCase 约定） ----------

type ExportData struct {
	SchemaVersion int             `json:"schemaVersion"`
	ExportedAt    string          `json:"exportedAt"`
	AppVersion    string          `json:"appVersion"`
	Services      []ExportService `json:"services"`
	Settings      ExportSettings  `json:"settings"`
}

type ExportService struct {
	Name        string             `json:"name"`
	Website     string             `json:"website"`
	ConsoleURL  string             `json:"consoleUrl"`
	DocsURL     string             `json:"docsUrl"`
	Notes       string             `json:"notes"`
	Tags        []string           `json:"tags"`
	Endpoints   []ExportEndpoint   `json:"endpoints"`
	Credentials []ExportCredential `json:"credentials,omitempty"`
}

type ExportEndpoint struct {
	Name       string `json:"name"`
	Method     string `json:"method"`
	URL        string `json:"url"`
	ParamsDesc string `json:"paramsDesc"`
	Notes      string `json:"notes"`
}

type ExportCredential struct {
	Type        string  `json:"type"`
	Name        string  `json:"name"`
	Ciphertext  string  `json:"ciphertext,omitempty"`  // 第一值密文 base64，可为空
	Nonce       string  `json:"nonce,omitempty"`       // 第一值 nonce base64，可为空
	Ciphertext2 string  `json:"ciphertext2"`           // 第二值密文 base64，必填
	Nonce2      string  `json:"nonce2"`                // 第二值 nonce base64，必填
	KeyVersion  int     `json:"keyVersion"`
	ExpiresAt   *string `json:"expiresAt"`
	Notes       string  `json:"notes"`
}

type ExportSettings struct {
	ExpiryWarnDays int `json:"expiryWarnDays"`
}

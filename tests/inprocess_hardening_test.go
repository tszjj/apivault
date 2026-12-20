package tests

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"apivault/internal/crypto"
	"apivault/internal/httpapi"
	"apivault/internal/mcpserver"
	"apivault/internal/service"
	"apivault/internal/store"
)

// newInProcessHardeningServer 装配一个进程内服务，MCP 端点使用极小的未认证限速参数
// （UnauthRateLimitRPM/Burst），以便覆盖"未认证请求限速"与"鉴权失败审计采样"分支。
func newInProcessHardeningServer(t *testing.T, trustProxy bool) *testServer {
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
		InitialAdminPassword: testAdminPassword,
		ExpiryWarnDays:       14,
		AppVersion:           "inprocess-hardening",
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
		// 未认证请求按 IP 的预鉴权限速：突发 2、每分钟 1 个令牌。
		UnauthRateLimitRPM:   1,
		UnauthRateLimitBurst: 2,
		Version:              "inprocess-hardening",
	})
	mux := http.NewServeMux()
	mux.Handle("/mcp", mcpSrv.Handler())
	mux.Handle("/", admin.Handler())
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	prevLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() { slog.SetDefault(prevLogger) })

	return &testServer{t: t, BaseURL: ts.URL, DataDir: dir, DBPath: dbPath}
}

// TestInProcessMcpUnauthRateLimit 覆盖：未认证 /mcp 请求按 IP 限速（429 + Retry-After），
// 且该路径不写审计；鉴权失败审计按 IP 采样（同 IP 60s 窗口内只写 1 条）。
func TestInProcessMcpUnauthRateLimit(t *testing.T) {
	srv := newInProcessHardeningServer(t, false)
	admin := newClient(t, srv.BaseURL, true)
	admin.mustLogin(testAdminPassword)

	// 无效 Token：突发 2 次放行（401），其后按 IP 限速 → 429 + Retry-After
	statuses := map[int]int{}
	for i := 0; i < 10; i++ {
		r := mcpRawPOST(t, srv.BaseURL, "avt_invalid_"+randomHex(8), nil, mcpInitBody)
		statuses[r.Status]++
		if r.Status == http.StatusTooManyRequests {
			if strings.TrimSpace(r.Header.Get("Retry-After")) == "" {
				t.Fatalf("未认证限速 429 应带 Retry-After: %s", r)
			}
			expectError(t, r, http.StatusTooManyRequests, "RATE_LIMITED")
		}
	}
	if statuses[http.StatusTooManyRequests] == 0 {
		t.Fatalf("未认证洪泛应触发 429，状态分布: %v", statuses)
	}

	// 鉴权失败审计按 IP 采样：同 IP 60s 窗口内只写 1 条 mcp.auth
	logs := fetchAllAudit(t, admin, "action=mcp.auth&page_size=100")
	if len(logs) != 1 {
		t.Fatalf("同 IP 60s 窗口内应只写 1 条 mcp.auth 审计，实际 %d 条", len(logs))
	}
	if logs[0].Status != "error" || logs[0].SourceType != "mcp" {
		t.Fatalf("mcp.auth 审计字段异常: %+v", logs[0])
	}
}

// TestInProcessOriginSchemeMismatch 覆盖 Origin 同源校验的协议分支：
// 向 http 服务发送 Origin: https://<host> 的写请求应 403；X-Forwarded-Proto 存在且信任代理时按其取值判定。
func TestInProcessOriginSchemeMismatch(t *testing.T) {
	srv := newInProcessHardeningServer(t, true)
	c := newClient(t, srv.BaseURL, true)
	c.mustLogin(testAdminPassword)

	host := strings.TrimPrefix(srv.BaseURL, "http://")
	// 协议不一致 → 403
	r := c.doH("POST", "/api/v1/services", map[string]any{"name": "origin-scheme-" + randSuffix()},
		map[string]string{"Origin": "https://" + host})
	expectError(t, r, http.StatusForbidden, "FORBIDDEN")
	if !strings.Contains(r.text(), "协议") {
		t.Fatalf("应因 Origin 协议不一致被拒: %s", r)
	}
	// 信任代理时按 X-Forwarded-Proto 判定：https 转发 + https Origin → 放行
	r = c.doH("POST", "/api/v1/services", map[string]any{"name": "origin-proxy-" + randSuffix()},
		map[string]string{"Origin": "https://" + host, "X-Forwarded-Proto": "https"})
	r.expect(t, http.StatusCreated)
	// 信任代理时按 X-Forwarded-Proto 判定：http 转发 + https Origin → 403
	r = c.doH("POST", "/api/v1/services", map[string]any{"name": "origin-proxy2-" + randSuffix()},
		map[string]string{"Origin": "https://" + host, "X-Forwarded-Proto": "http"})
	expectError(t, r, http.StatusForbidden, "FORBIDDEN")
}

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

// newInProcessMcpLimitServer 装配一个进程内服务，MCP 端点使用极小的按 Token 限速参数
// （RateLimitRPM/Burst），用于覆盖 rateLimitMiddleware 的令牌桶超限分支（429 + Retry-After）。
func newInProcessMcpLimitServer(t *testing.T) *testServer {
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
		AppVersion:           "inprocess-mcp-limit",
		DBPath:               dbPath,
	})
	if err != nil {
		t.Fatalf("构造 service 失败: %v", err)
	}

	admin := httpapi.New(svc, httpapi.Config{CookieSecure: false})
	mcpSrv := mcpserver.New(svc, mcpserver.Config{
		AllowedOrigins: []string{"https://allowed.example"},
		RateLimitRPM:   1,
		RateLimitBurst: 1,
		// 未认证限速单独放宽，避免抢在按 Token 限速之前返回 429。
		UnauthRateLimitRPM:   60000,
		UnauthRateLimitBurst: 5000,
		Version:              "inprocess-mcp-limit",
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

// TestInProcessMcpTokenRateLimit 覆盖按 Token 的令牌桶限流：突发 1 时第 2 次起返回 429 + Retry-After。
func TestInProcessMcpTokenRateLimit(t *testing.T) {
	srv := newInProcessMcpLimitServer(t)
	admin := newClient(t, srv.BaseURL, true)
	admin.mustLogin(testAdminPassword)
	_, plaintext, _ := admin.createToken("inproc-limit-" + randSuffix())

	// 第 1 次消耗唯一令牌 → 放行
	mcpRawPOST(t, srv.BaseURL, plaintext, nil, mcpInitBody).expect(t, 200)
	// 第 2、3 次 → 429 + Retry-After
	for i := 0; i < 2; i++ {
		r := mcpRawPOST(t, srv.BaseURL, plaintext, nil, mcpInitBody)
		if r.Status != http.StatusTooManyRequests {
			t.Fatalf("第 %d 次超额请求应返回 429，实际 %s", i+2, r)
		}
		if strings.TrimSpace(r.Header.Get("Retry-After")) == "" {
			t.Fatalf("429 响应应带 Retry-After: %s", r)
		}
	}
}

// Package mcpserver 实现无状态 Streamable HTTP MCP 端点：Origin 白名单、Bearer 鉴权、按 Token 限流与 6 个工具。
package mcpserver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"apivault/internal/apperr"
	"apivault/internal/model"
	"apivault/internal/service"
)

// Config 是 MCP 服务端的配置。
type Config struct {
	AllowedOrigins []string
	RateLimitRPM   int // <=0 使用默认 60
	RateLimitBurst int // <=0 使用默认 20
	// UnauthRateLimitRPM/UnauthRateLimitBurst 是"未认证请求"按客户端 IP 的预鉴权限速。
	// <=0 时沿用 RateLimitRPM / RateLimitBurst。
	UnauthRateLimitRPM   int
	UnauthRateLimitBurst int
	TrustProxy           bool
	Version              string
}

// Server 聚合 MCP 服务实例、中间件与限流器。
type Server struct {
	svc            *service.Service
	cfg            Config
	allowedOrigins map[string]struct{}
	mcpServer      *mcp.Server
	limiter        *rateLimiter
	ipLimiter      *ipRateLimiter
	auditSampler   *auditSampler
	handler        http.Handler
	reqSeq         atomic.Uint64
}

// New 构造 MCP 服务端并注册 6 个工具。
func New(svc *service.Service, cfg Config) *Server {
	if cfg.RateLimitRPM <= 0 {
		cfg.RateLimitRPM = 60
	}
	if cfg.RateLimitBurst <= 0 {
		cfg.RateLimitBurst = 20
	}
	// 未认证请求限速：未显式配置时沿用按 Token 的限流参数。
	if cfg.UnauthRateLimitRPM <= 0 {
		cfg.UnauthRateLimitRPM = cfg.RateLimitRPM
	}
	if cfg.UnauthRateLimitBurst <= 0 {
		cfg.UnauthRateLimitBurst = cfg.RateLimitBurst
	}
	if strings.TrimSpace(cfg.Version) == "" {
		cfg.Version = "dev"
	}

	s := &Server{
		svc:            svc,
		cfg:            cfg,
		allowedOrigins: make(map[string]struct{}, len(cfg.AllowedOrigins)),
		limiter:        newRateLimiter(cfg.RateLimitRPM, cfg.RateLimitBurst),
		ipLimiter:      newIPRateLimiter(cfg.UnauthRateLimitRPM, cfg.UnauthRateLimitBurst),
		auditSampler:   newAuditSampler(auditSamplerWindow, auditSamplerMaxEntries),
	}
	for _, o := range cfg.AllowedOrigins {
		if n := normalizeOrigin(o); n != "" {
			s.allowedOrigins[n] = struct{}{}
		}
	}

	// 不启用默认的 logging 能力：v1 仅暴露 Tools。
	s.mcpServer = mcp.NewServer(
		&mcp.Implementation{Name: "apivault", Version: cfg.Version},
		&mcp.ServerOptions{Capabilities: &mcp.ServerCapabilities{}},
	)
	s.registerTools()

	// 无状态 Streamable HTTP：每个请求独立处理，返回纯 JSON，请求体上限 1 MiB。
	sdkHandler := mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return s.mcpServer },
		&mcp.StreamableHTTPOptions{
			Stateless:           true,
			JSONResponse:        true,
			MaxRequestBodyBytes: 1 << 20,
		},
	)

	// 中间件顺序（由外到内）：RequestID → Origin 白名单 → 未认证请求 IP 限流 → Bearer 鉴权 → 令牌桶限流 → 注入 Caller → SDK。
	var h http.Handler = sdkHandler
	h = s.callerMiddleware(h)
	h = s.rateLimitMiddleware(h)
	h = s.authMiddleware(h)
	h = s.unauthRateLimitMiddleware(h)
	h = s.originMiddleware(h)
	h = s.requestIDMiddleware(h)
	s.handler = h
	return s
}

// Handler 返回完整的 MCP HTTP 处理器。
func (s *Server) Handler() http.Handler {
	return s.handler
}

// ---------- 上下文键与取值 ----------

type ctxKey int

const (
	ctxKeyRequestID ctxKey = iota
	ctxKeyToken
	ctxKeyCaller
)

func requestIDFrom(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKeyRequestID).(string); ok {
		return v
	}
	return ""
}

func tokenFrom(ctx context.Context) *model.Token {
	if v, ok := ctx.Value(ctxKeyToken).(*model.Token); ok {
		return v
	}
	return nil
}

func callerFromContext(ctx context.Context) (model.Caller, bool) {
	v, ok := ctx.Value(ctxKeyCaller).(model.Caller)
	return v, ok
}

// ---------- 中间件 ----------

func (s *Server) newRequestID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("%08x%08x", uint32(time.Now().UnixNano()), uint32(s.reqSeq.Add(1)))
}

func (s *Server) requestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := s.newRequestID()
		w.Header().Set("X-Request-Id", id)
		ctx := context.WithValue(r.Context(), ctxKeyRequestID, id)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func normalizeOrigin(o string) string {
	return strings.TrimRight(strings.TrimSpace(o), "/")
}

// originMiddleware：Origin 非空时必须精确命中白名单；为空（非浏览器客户端）放行。
func (s *Server) originMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
			if _, ok := s.allowedOrigins[normalizeOrigin(origin)]; !ok {
				writeJSONError(w, http.StatusForbidden, "FORBIDDEN", "请求来源 Origin 不在允许列表中")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// unauthRateLimitMiddleware：按客户端 IP 对"未认证请求"预鉴权限速。
// 位于 Origin 校验之后、Bearer 鉴权之前：攻击者即使持有有效 Token 之外的任意凭据，
// 也无法以高速率消耗服务端 CPU 与审计写入能力。超限返回 429 + Retry-After: 1。
// 该路径不写审计（限流本身不得放大审计表写入量）。
func (s *Server) unauthRateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r, s.cfg.TrustProxy)
		if !s.ipLimiter.allow(ip) {
			w.Header().Set("Retry-After", "1")
			writeJSONError(w, http.StatusTooManyRequests, "RATE_LIMITED", "请求过于频繁，请稍后重试")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// authMiddleware：校验 Authorization: Bearer <token>；失败返回 401 并按 IP 采样写 mcp.auth 审计。
func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := requestIDFrom(r.Context())
		start := time.Now()
		ip := clientIP(r, s.cfg.TrustProxy)

		header := strings.TrimSpace(r.Header.Get("Authorization"))
		parts := strings.Fields(header)
		var (
			tk     *model.Token
			reason string
		)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
			reason = "鉴权失败：缺少或格式错误的 Authorization 头"
		} else {
			var err error
			tk, err = s.svc.VerifyMcpToken(r.Context(), parts[1])
			if err != nil {
				if ae, ok := apperr.As(err); ok && ae.HTTPStatus == http.StatusUnauthorized {
					reason = "鉴权失败：Token 无效或已吊销"
				} else {
					slog.Error("MCP Token 校验失败", "request_id", reqID, "error", err)
					reason = "鉴权失败：Token 校验异常"
				}
			}
		}

		if tk == nil {
			// 鉴权失败审计按 IP 采样：同一 IP 在 60s 窗口内只写 1 条，其余仅计数。
			// 防止未认证洪泛放大审计表写入量（写连接只有 1 个）。
			if allowed, skipped := s.auditSampler.allow(ip); allowed {
				audit := &model.AuditLog{
					TS:         time.Now().UTC().Format(time.RFC3339),
					SourceType: "mcp",
					SourceName: "",
					Action:     "mcp.auth",
					Summary:    reason,
					Status:     "error",
					DurationMS: time.Since(start).Milliseconds(),
					RequestID:  reqID,
				}
				if err := s.svc.RecordAudit(r.Context(), audit); err != nil {
					slog.Warn("写入 MCP 鉴权失败审计失败", "request_id", reqID, "error", err)
				}
			} else {
				// 仅记录计数，不含任何 Token 内容。
				slog.Debug("MCP 鉴权失败审计按 IP 采样跳过",
					"request_id", reqID, "ip", ip, "skipped", skipped)
			}
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "未授权：缺少或无效的 Bearer Token")
			return
		}

		// 鉴权成功：归还预鉴权令牌，使已认证流量不占用未认证请求的额度。
		s.ipLimiter.release(ip)

		ctx := context.WithValue(r.Context(), ctxKeyToken, tk)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// rateLimitMiddleware：按 Token ID 令牌桶限流，超限返回 429 + Retry-After: 1。
func (s *Server) rateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tk := tokenFrom(r.Context())
		if tk == nil {
			writeJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "未授权")
			return
		}
		if !s.limiter.allow(tk.ID) {
			w.Header().Set("Retry-After", "1")
			writeJSONError(w, http.StatusTooManyRequests, "RATE_LIMITED", "请求过于频繁，请稍后重试")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// callerMiddleware：把当前 Token 对应的 model.Caller 注入 context，供工具处理器与 service 审计使用。
func (s *Server) callerMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tk := tokenFrom(r.Context())
		if tk == nil {
			writeJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "未授权")
			return
		}
		caller := model.Caller{
			SourceType:     "mcp",
			Name:           tk.Name,
			TokenID:        tk.ID,
			AllowCredRead:  tk.AllowCredRead,
			AllowCredWrite: tk.AllowCredWrite,
			RequestID:      requestIDFrom(r.Context()),
			IP:             clientIP(r, s.cfg.TrustProxy),
		}
		ctx := context.WithValue(r.Context(), ctxKeyCaller, caller)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// ---------- 响应与工具函数 ----------

type errorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type errorEnvelope struct {
	Error errorBody `json:"error"`
}

func writeJSONError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(errorEnvelope{Error: errorBody{Code: code, Message: message}})
}

// clientIP：仅当信任代理且 X-Forwarded-For 非空时取第一个值，否则取 RemoteAddr 的 host。
func clientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); strings.TrimSpace(xff) != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if first != "" {
				return first
			}
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

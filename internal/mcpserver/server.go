// Package mcpserver 实现无状态 Streamable HTTP MCP 端点：Origin 白名单、Bearer 鉴权、按 Token 限流与 5 个工具。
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
	TrustProxy     bool
	Version        string
}

// Server 聚合 MCP 服务实例、中间件与限流器。
type Server struct {
	svc            *service.Service
	cfg            Config
	allowedOrigins map[string]struct{}
	mcpServer      *mcp.Server
	limiter        *rateLimiter
	handler        http.Handler
	reqSeq         atomic.Uint64
}

// New 构造 MCP 服务端并注册 5 个工具。
func New(svc *service.Service, cfg Config) *Server {
	if cfg.RateLimitRPM <= 0 {
		cfg.RateLimitRPM = 60
	}
	if cfg.RateLimitBurst <= 0 {
		cfg.RateLimitBurst = 20
	}
	if strings.TrimSpace(cfg.Version) == "" {
		cfg.Version = "dev"
	}

	s := &Server{
		svc:            svc,
		cfg:            cfg,
		allowedOrigins: make(map[string]struct{}, len(cfg.AllowedOrigins)),
		limiter:        newRateLimiter(cfg.RateLimitRPM, cfg.RateLimitBurst),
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

	// 中间件顺序（由外到内）：RequestID → Origin 白名单 → Bearer 鉴权 → 令牌桶限流 → 注入 Caller → SDK。
	var h http.Handler = sdkHandler
	h = s.callerMiddleware(h)
	h = s.rateLimitMiddleware(h)
	h = s.authMiddleware(h)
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

// authMiddleware：校验 Authorization: Bearer <token>；失败返回 401 并写 mcp.auth 审计。
func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := requestIDFrom(r.Context())
		start := time.Now()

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
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "未授权：缺少或无效的 Bearer Token")
			return
		}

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
			SourceType:    "mcp",
			Name:          tk.Name,
			TokenID:       tk.ID,
			AllowCredRead: tk.AllowCredRead,
			RequestID:     requestIDFrom(r.Context()),
			IP:            clientIP(r, s.cfg.TrustProxy),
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

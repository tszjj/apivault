// Package httpapi 实现管理端 HTTP 接口：会话鉴权、CSRF 防护、REST 路由与内嵌前端静态资源。
package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"apivault/internal/apperr"
	"apivault/internal/model"
	"apivault/internal/service"
	"apivault/internal/web"
)

// Config 是管理端 HTTP 服务的配置。
type Config struct {
	CookieSecure bool
	TrustProxy   bool
}

// Server 聚合管理端路由与中间件。
type Server struct {
	svc     *service.Service
	cfg     Config
	dist    fs.FS
	routes  []route
	handler http.Handler
	reqSeq  atomic.Uint64
}

// New 创建管理端 HTTP 服务。路由与中间件链在创建时一次性组装。
func New(svc *service.Service, cfg Config) *Server {
	dist, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		// web.Dist 由 //go:embed 固定生成，dist 目录必然存在；此处不可恢复。
		panic(fmt.Sprintf("httpapi: 加载内嵌静态资源失败: %v", err))
	}
	s := &Server{
		svc:  svc,
		cfg:  cfg,
		dist: dist,
	}
	s.registerRoutes()
	// 中间件顺序（由外到内）：RequestID → 安全响应头 → 访问日志 → 路由。
	base := http.HandlerFunc(s.dispatch)
	var h http.Handler = base
	h = s.accessLogMiddleware(h)
	h = securityHeadersMiddleware(h)
	h = s.requestIDMiddleware(h)
	s.handler = h
	return s
}

// Handler 返回完整的 HTTP 处理器（含 RequestID、安全响应头、访问日志中间件）。
func (s *Server) Handler() http.Handler {
	return s.handler
}

// ---------- 上下文键 ----------

type ctxKey int

const (
	ctxKeyRequestID ctxKey = iota
	ctxKeySession
)

func requestIDFrom(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKeyRequestID).(string); ok {
		return v
	}
	return ""
}

func sessionFrom(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKeySession).(string); ok {
		return v
	}
	return ""
}

// ---------- 中间件 ----------

// newRequestID 生成 16 位十六进制请求 ID。
func (s *Server) newRequestID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	// 极端情况下 crypto/rand 不可用：退化为序号与时间混合，仍保证非空且唯一性足够。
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

const contentSecurityPolicy = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'"

func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// statusRecorder 记录响应状态码，用于访问日志。
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	if sr.status == 0 {
		sr.status = code
	}
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(p []byte) (int, error) {
	if sr.status == 0 {
		sr.status = http.StatusOK
	}
	return sr.ResponseWriter.Write(p)
}

func (s *Server) accessLogMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		attrs := []any{
			"request_id", requestIDFrom(r.Context()),
			"method", r.Method,
			"path", r.URL.Path,
			"status", status,
			"duration_ms", time.Since(start).Milliseconds(),
			"ip", clientIP(r, s.cfg.TrustProxy),
		}
		switch {
		case status >= 500:
			slog.Error("HTTP 请求处理完成", attrs...)
		case status >= 400:
			slog.Warn("HTTP 请求处理完成", attrs...)
		default:
			slog.Info("HTTP 请求处理完成", attrs...)
		}
	})
}

// ---------- 路由分发 ----------

type handlerFunc func(w http.ResponseWriter, r *http.Request, params map[string]string)

type route struct {
	method  string
	segs    []string
	handler handlerFunc
}

func (s *Server) addRoute(method, pattern string, h handlerFunc) {
	pattern = strings.TrimPrefix(pattern, "/")
	s.routes = append(s.routes, route{
		method:  method,
		segs:    strings.Split(pattern, "/"),
		handler: h,
	})
}

func splitPath(p string) []string {
	p = strings.TrimPrefix(p, "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

func matchRoute(rt route, parts []string) (map[string]string, bool) {
	if len(rt.segs) != len(parts) {
		return nil, false
	}
	var params map[string]string
	for i, seg := range rt.segs {
		if len(seg) > 2 && seg[0] == '{' && seg[len(seg)-1] == '}' {
			// 空路径段（如尾随斜杠）不视为合法参数。
			if parts[i] == "" {
				return nil, false
			}
			if params == nil {
				params = make(map[string]string, 1)
			}
			params[seg[1:len(seg)-1]] = parts[i]
			continue
		}
		if seg != parts[i] {
			return nil, false
		}
	}
	if params == nil {
		params = map[string]string{}
	}
	return params, true
}

// dispatch 是 httpapi 的顶层路由：/healthz、/readyz、/api/*、/mcp、其余走静态资源与 SPA 回退。
func (s *Server) dispatch(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/healthz":
		s.handleHealthz(w, r)
	case p == "/readyz":
		s.handleReadyz(w, r)
	case p == "/api" || strings.HasPrefix(p, "/api/"):
		s.serveAPI(w, r)
	case p == "/mcp" || strings.HasPrefix(p, "/mcp/"):
		// /mcp 由进程级路由挂载到 MCP 处理器；此处仅处理误入管理端的请求。
		s.writeError(w, r, apperr.NotFound("接口不存在"))
	default:
		s.serveStatic(w, r)
	}
}

// isPublicAPI 判断 /api/v1 路径是否无需会话鉴权。
func isPublicAPI(method, path string) bool {
	switch {
	case method == http.MethodPost && path == "/api/v1/auth/setup":
		return true
	case method == http.MethodPost && path == "/api/v1/auth/login":
		return true
	case method == http.MethodGet && path == "/api/v1/auth/status":
		return true
	}
	return false
}

// serveAPI 对 /api/v1/* 依次执行 CSRF 校验、会话鉴权，然后进入路由表。
func (s *Server) serveAPI(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	isV1 := strings.HasPrefix(p, "/api/v1/")

	if isV1 {
		// CSRF：所有非安全方法的 /api/v1/* 请求都必须携带自定义头，且 Origin（如存在）与 Host 同源。
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			// 免 CSRF
		default:
			if r.Header.Get("X-Requested-With") != "XMLHttpRequest" {
				s.writeError(w, r, apperr.New("FORBIDDEN", "缺少 X-Requested-With 请求头", http.StatusForbidden))
				return
			}
			if origin := r.Header.Get("Origin"); origin != "" {
				u, err := url.Parse(origin)
				if err != nil || u.Host == "" {
					s.writeError(w, r, apperr.New("FORBIDDEN", "请求来源 Origin 格式无效", http.StatusForbidden))
					return
				}
				// 同源校验：协议与主机都必须一致。
				// 有效协议：TLS 直连为 https；反代终止 TLS 时取 X-Forwarded-Proto（需 APIVAULT_TRUST_PROXY=true）；
				// 其余情况为 http。主机必须与 Host 头一致。
				if !strings.EqualFold(u.Scheme, effectiveScheme(r, s.cfg.TrustProxy)) {
					s.writeError(w, r, apperr.New("FORBIDDEN", "请求来源 Origin 协议与实际访问协议不一致", http.StatusForbidden))
					return
				}
				if !strings.EqualFold(u.Host, r.Host) {
					s.writeError(w, r, apperr.New("FORBIDDEN", "请求来源 Origin 与 Host 不一致", http.StatusForbidden))
					return
				}
			}
		}

		// 会话鉴权：除公开接口外均校验 sid Cookie。
		if !isPublicAPI(r.Method, p) {
			c, err := r.Cookie("sid")
			if err != nil || c.Value == "" {
				s.writeError(w, r, apperr.Unauthorized("未登录或会话已失效"))
				return
			}
			if err := s.svc.ValidateSession(r.Context(), c.Value); err != nil {
				s.writeError(w, r, err)
				return
			}
			ctx := context.WithValue(r.Context(), ctxKeySession, c.Value)
			r = r.WithContext(ctx)
		}
	}

	s.routeAPI(w, r)
}

func (s *Server) routeAPI(w http.ResponseWriter, r *http.Request) {
	parts := splitPath(r.URL.Path)
	var allowed []string
	for _, rt := range s.routes {
		params, ok := matchRoute(rt, parts)
		if !ok {
			continue
		}
		if rt.method == r.Method {
			rt.handler(w, r, params)
			return
		}
		allowed = append(allowed, rt.method)
	}
	if len(allowed) > 0 {
		w.Header().Set("Allow", strings.Join(allowed, ", "))
		s.writeError(w, r, apperr.New("METHOD_NOT_ALLOWED", "请求方法不被支持", http.StatusMethodNotAllowed))
		return
	}
	s.writeError(w, r, apperr.NotFound("接口不存在"))
}

// caller 构造管理端调用者信息，供 service 层审计使用。
func (s *Server) caller(r *http.Request) model.Caller {
	return model.Caller{
		SourceType: "admin",
		Name:       "admin",
		RequestID:  requestIDFrom(r.Context()),
		IP:         clientIP(r, s.cfg.TrustProxy),
	}
}

// clientIP 解析客户端 IP：仅当信任代理且 X-Forwarded-For 非空时取第一个值，否则取 RemoteAddr 的 host。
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

// effectiveScheme 计算本次请求的"有效协议"，用于 Origin 同源校验。
//
// 取值顺序：
//  1. r.TLS != nil（TLS 直连）→ https
//  2. 信任代理（APIVAULT_TRUST_PROXY=true）且存在 X-Forwarded-Proto → 取其首个值（https/http）
//  3. 其余 → http
//
// 部署前置条件：若由反向代理终止 TLS（Caddy/Nginx），必须设置 APIVAULT_TRUST_PROXY=true
// 并由代理透传 X-Forwarded-Proto，否则浏览器发起的 https 页面请求会被判定为协议不一致而 403。
func effectiveScheme(r *http.Request, trustProxy bool) string {
	if r.TLS != nil {
		return "https"
	}
	if trustProxy {
		if proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); proto != "" {
			first := strings.TrimSpace(strings.Split(proto, ",")[0])
			switch strings.ToLower(first) {
			case "https":
				return "https"
			case "http":
				return "http"
			}
		}
	}
	return "http"
}

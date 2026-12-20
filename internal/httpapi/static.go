package httpapi

import (
	"bytes"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"
)

// staticContentTypes 显式指定常见前端资源类型，避免 Windows 注册表 mime 映射不一致（如 .js 被识别为 text/plain）。
var staticContentTypes = map[string]string{
	".html":  "text/html; charset=utf-8",
	".htm":   "text/html; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".mjs":   "text/javascript; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".json":  "application/json; charset=utf-8",
	".map":   "application/json; charset=utf-8",
	".svg":   "image/svg+xml",
	".png":   "image/png",
	".jpg":   "image/jpeg",
	".jpeg":  "image/jpeg",
	".gif":   "image/gif",
	".webp":  "image/webp",
	".ico":   "image/x-icon",
	".woff":  "font/woff",
	".woff2": "font/woff2",
	".ttf":   "font/ttf",
	".txt":   "text/plain; charset=utf-8",
	".wasm":  "application/wasm",
}

func contentTypeFor(name string) string {
	ext := strings.ToLower(path.Ext(name))
	if ct, ok := staticContentTypes[ext]; ok {
		return ct
	}
	return "application/octet-stream"
}

const (
	cacheImmutable = "public, max-age=31536000, immutable"
	cacheNoCache   = "no-cache"
)

// serveStatic 提供内嵌前端静态资源：
//   - 存在的文件直接返回，/assets/ 下带哈希的资源长缓存，其余（含 index.html）no-cache；
//   - 不存在的无扩展名路径回退 index.html（History 路由）；
//   - 不存在的带扩展名路径返回 404。
func (s *Server) serveStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte("method not allowed"))
		return
	}

	name := strings.TrimPrefix(r.URL.Path, "/")
	if name == "" {
		s.serveIndex(w, r)
		return
	}

	if fs.ValidPath(name) {
		if data, err := fs.ReadFile(s.dist, name); err == nil {
			// 目录不会被 ReadFile 成功读取；此处必为普通文件。
			cache := cacheNoCache
			if strings.HasPrefix(name, "assets/") {
				cache = cacheImmutable
			}
			s.serveBytes(w, r, name, data, cache)
			return
		}
	}

	// 路径不存在：带扩展名视为缺失资源返回 404，否则回退 SPA 入口。
	if path.Ext(name) != "" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("404 page not found"))
		return
	}
	s.serveIndex(w, r)
}

func (s *Server) serveIndex(w http.ResponseWriter, r *http.Request) {
	data, err := fs.ReadFile(s.dist, "index.html")
	if err != nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("404 page not found"))
		return
	}
	s.serveBytes(w, r, "index.html", data, cacheNoCache)
}

func (s *Server) serveBytes(w http.ResponseWriter, r *http.Request, name string, data []byte, cacheControl string) {
	h := w.Header()
	h.Set("Content-Type", contentTypeFor(name))
	h.Set("Cache-Control", cacheControl)
	http.ServeContent(w, r, path.Base(name), time.Time{}, bytes.NewReader(data))
}

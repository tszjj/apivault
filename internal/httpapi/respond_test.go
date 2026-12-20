package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseID(t *testing.T) {
	okCases := map[string]int64{
		"1":                   1,
		"42":                  42,
		"9223372036854775807": 9223372036854775807,
	}
	for in, want := range okCases {
		got, ae := parseID(in)
		if ae != nil || got != want {
			t.Fatalf("parseID(%q) = (%d, %v), want (%d, nil)", in, got, ae, want)
		}
	}
	badCases := []string{"", "0", "-1", "+1", "1.5", "abc", "1a", " 1", "99999999999999999999"}
	for _, in := range badCases {
		if _, ae := parseID(in); ae == nil {
			t.Fatalf("parseID(%q) 应返回校验错误", in)
		}
	}
}

func TestParsePagination(t *testing.T) {
	cases := []struct {
		query          string
		page, pageSize int
		wantErr        bool
	}{
		{"", 1, 20, false},
		{"page=3&page_size=100", 3, 100, false},
		{"page=1&page_size=1", 1, 1, false},
		{"page=0", 0, 0, true},
		{"page=-1", 0, 0, true},
		{"page=abc", 0, 0, true},
		{"page=1.5", 0, 0, true},
		{"page_size=0", 0, 0, true},
		{"page_size=101", 0, 0, true},
		{"page_size=-5", 0, 0, true},
		{"page_size=x", 0, 0, true},
	}
	for _, c := range cases {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/services?"+c.query, nil)
		page, size, ae := parsePagination(r)
		if c.wantErr {
			if ae == nil {
				t.Fatalf("query %q 应返回校验错误", c.query)
			}
			continue
		}
		if ae != nil || page != c.page || size != c.pageSize {
			t.Fatalf("query %q = (%d,%d,%v), want (%d,%d,nil)", c.query, page, size, ae, c.page, c.pageSize)
		}
	}
}

type sampleBody struct {
	Name  string `json:"name"`
	Limit int    `json:"limit"`
}

func TestDecodeJSONBody(t *testing.T) {
	newReq := func(body string) (*httptest.ResponseRecorder, *http.Request) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(body))
		return w, r
	}

	// 正常
	w, r := newReq(`{"name":"ok","limit":5}`)
	var dst sampleBody
	if ae := decodeJSONBody(w, r, &dst); ae != nil || dst.Name != "ok" || dst.Limit != 5 {
		t.Fatalf("正常请求解析失败: %+v %v", dst, ae)
	}

	// 未知字段
	w, r = newReq(`{"name":"ok","unknown":1}`)
	dst = sampleBody{}
	if ae := decodeJSONBody(w, r, &dst); ae == nil || !strings.Contains(ae.Message, "未知字段") {
		t.Fatalf("未知字段应被拒绝: %v", ae)
	}

	// 非法 JSON
	w, r = newReq(`{"name":`)
	dst = sampleBody{}
	if ae := decodeJSONBody(w, r, &dst); ae == nil || ae.HTTPStatus != 400 {
		t.Fatalf("非法 JSON 应返回 400: %v", ae)
	}

	// 字段类型错误
	w, r = newReq(`{"limit":"many"}`)
	dst = sampleBody{}
	if ae := decodeJSONBody(w, r, &dst); ae == nil || ae.HTTPStatus != 400 {
		t.Fatalf("类型错误应返回 400: %v", ae)
	}

	// 多个 JSON 值
	w, r = newReq(`{"name":"a"}{"name":"b"}`)
	dst = sampleBody{}
	if ae := decodeJSONBody(w, r, &dst); ae == nil {
		t.Fatal("多个 JSON 值应被拒绝")
	}

	// 空请求体
	w, r = newReq(``)
	dst = sampleBody{}
	if ae := decodeJSONBody(w, r, &dst); ae == nil {
		t.Fatal("空请求体应被拒绝")
	}

	// 超过 1 MiB
	big := `{"name":"` + strings.Repeat("a", 1<<20) + `"}`
	w, r = newReq(big)
	dst = sampleBody{}
	ae := decodeJSONBody(w, r, &dst)
	if ae == nil || !strings.Contains(ae.Message, "1 MiB") {
		t.Fatalf("超过 1 MiB 应被拒绝: %v", ae)
	}
}

func TestRouteAPI(t *testing.T) {
	s := &Server{}
	hit := ""
	s.addRoute(http.MethodGet, "/api/v1/services", func(w http.ResponseWriter, r *http.Request, p map[string]string) {
		hit = "list"
		w.WriteHeader(http.StatusOK)
	})
	s.addRoute(http.MethodGet, "/api/v1/services/{id}", func(w http.ResponseWriter, r *http.Request, p map[string]string) {
		hit = "get:" + p["id"]
		w.WriteHeader(http.StatusOK)
	})

	// 集合路由
	w := httptest.NewRecorder()
	s.routeAPI(w, httptest.NewRequest(http.MethodGet, "/api/v1/services", nil))
	if hit != "list" || w.Code != http.StatusOK {
		t.Fatalf("集合路由匹配失败: hit=%q code=%d", hit, w.Code)
	}

	// 带参数路由
	w = httptest.NewRecorder()
	s.routeAPI(w, httptest.NewRequest(http.MethodGet, "/api/v1/services/123", nil))
	if hit != "get:123" || w.Code != http.StatusOK {
		t.Fatalf("参数路由匹配失败: hit=%q code=%d", hit, w.Code)
	}

	// 方法不支持 → 405 JSON + Allow
	w = httptest.NewRecorder()
	s.routeAPI(w, httptest.NewRequest(http.MethodPost, "/api/v1/services", nil))
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET" {
		t.Fatalf("405 处理失败: code=%d allow=%q", w.Code, w.Header().Get("Allow"))
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Fatalf("405 Content-Type 错误: %q", ct)
	}
	if !strings.Contains(w.Body.String(), `"METHOD_NOT_ALLOWED"`) {
		t.Fatalf("405 响应体错误: %s", w.Body.String())
	}

	// 尾随斜杠不应误匹配集合路由 → 404 JSON
	hit = ""
	w = httptest.NewRecorder()
	s.routeAPI(w, httptest.NewRequest(http.MethodGet, "/api/v1/services/", nil))
	if hit != "" || w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), `"NOT_FOUND"`) {
		t.Fatalf("未知路由处理失败: hit=%q code=%d body=%s", hit, w.Code, w.Body.String())
	}
}

func TestClientIP(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "192.0.2.10:5555"
	if got := clientIP(r, false); got != "192.0.2.10" {
		t.Fatalf("trustProxy=false 应取 RemoteAddr host，得到 %q", got)
	}

	r.Header.Set("X-Forwarded-For", " 203.0.113.9 , 10.0.0.1")
	if got := clientIP(r, false); got != "192.0.2.10" {
		t.Fatalf("trustProxy=false 不应信任 XFF，得到 %q", got)
	}
	if got := clientIP(r, true); got != "203.0.113.9" {
		t.Fatalf("trustProxy=true 应取 XFF 第一个值，得到 %q", got)
	}

	r2 := httptest.NewRequest(http.MethodGet, "/", nil)
	r2.RemoteAddr = "[::1]:1234"
	if got := clientIP(r2, true); got != "::1" {
		t.Fatalf("IPv6 RemoteAddr 解析失败: %q", got)
	}
	r2.Header.Set("X-Forwarded-For", "   ")
	if got := clientIP(r2, true); got != "::1" {
		t.Fatalf("空白 XFF 应回退 RemoteAddr: %q", got)
	}
}

func TestIsPublicAPI(t *testing.T) {
	public := []struct{ m, p string }{
		{http.MethodPost, "/api/v1/auth/setup"},
		{http.MethodPost, "/api/v1/auth/login"},
		{http.MethodGet, "/api/v1/auth/status"},
	}
	for _, c := range public {
		if !isPublicAPI(c.m, c.p) {
			t.Fatalf("%s %s 应为公开接口", c.m, c.p)
		}
	}
	nonPublic := []struct{ m, p string }{
		{http.MethodGet, "/api/v1/auth/me"},
		{http.MethodPost, "/api/v1/auth/logout"},
		{http.MethodPut, "/api/v1/auth/password"},
		{http.MethodGet, "/api/v1/services"},
		{http.MethodGet, "/api/v1/auth/login"},
		{http.MethodPost, "/api/v1/auth/status"},
	}
	for _, c := range nonPublic {
		if isPublicAPI(c.m, c.p) {
			t.Fatalf("%s %s 不应为公开接口", c.m, c.p)
		}
	}
}

func TestSecurityHeadersMiddleware(t *testing.T) {
	h := securityHeadersMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	want := map[string]string{
		"Content-Security-Policy": "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'",
		"X-Content-Type-Options":  "nosniff",
		"X-Frame-Options":         "DENY",
		"Referrer-Policy":         "no-referrer",
	}
	for k, v := range want {
		if got := w.Header().Get(k); got != v {
			t.Fatalf("响应头 %s = %q, want %q", k, got, v)
		}
	}
}

func TestRequestIDMiddleware(t *testing.T) {
	var got string
	h := (&Server{}).requestIDMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = requestIDFrom(r.Context())
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	hid := w.Header().Get("X-Request-Id")
	if len(hid) != 16 || got != hid {
		t.Fatalf("RequestID 错误: header=%q ctx=%q", hid, got)
	}
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, httptest.NewRequest(http.MethodGet, "/", nil))
	if w2.Header().Get("X-Request-Id") == hid {
		t.Fatal("连续请求的 RequestID 不应相同")
	}
	// 不信任客户端传入的 X-Request-Id
	w3 := httptest.NewRecorder()
	r3 := httptest.NewRequest(http.MethodGet, "/", nil)
	r3.Header.Set("X-Request-Id", "attacker-supplied")
	h.ServeHTTP(w3, r3)
	if w3.Header().Get("X-Request-Id") == "attacker-supplied" {
		t.Fatal("不应回显客户端提供的 X-Request-Id")
	}
}

func TestStaticCacheHelpers(t *testing.T) {
	if ct := contentTypeFor("assets/index-abc.js"); !strings.HasPrefix(ct, "text/javascript") {
		t.Fatalf("js 类型错误: %q", ct)
	}
	if ct := contentTypeFor("index.html"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("html 类型错误: %q", ct)
	}
	if ct := contentTypeFor("x.unknown"); ct != "application/octet-stream" {
		t.Fatalf("未知类型错误: %q", ct)
	}
}

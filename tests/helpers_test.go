// Package tests 是 API 资产管理工具（apivault）的端到端测试。
//
// 测试通过构建并启动真实二进制（bin/apivault.exe）对 HTTP 接口做黑盒验证：
// 每个测试实例使用随机空闲端口、独立临时数据目录、随机主密钥，结束后清理进程与目录。
package tests

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"apivault/internal/model"
)

const (
	// testAdminPassword 初始管理员密码（满足策略：>=10 位且含字母与数字）。
	testAdminPassword = "QaAdminPassw0rd!2026"
	// testAdminPassword2 改密用的新密码。
	testAdminPassword2 = "QaAdminPassw0rd!2027"
)

// ---------------------------------------------------------------------------
// 项目定位与二进制构建
// ---------------------------------------------------------------------------

func projectRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatalf("无法通过 runtime.Caller 定位测试文件路径")
	}
	dir := filepath.Dir(file)
	for i := 0; i < 10; i++ {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatalf("从 %s 向上未找到 go.mod", filepath.Dir(file))
	return ""
}

// baseEnv 返回去掉所有 APIVAULT_* 变量后的进程环境，避免外部环境污染测试。
func baseEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		name := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			name = kv[:i]
		}
		if strings.HasPrefix(strings.ToUpper(name), "APIVAULT_") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

var (
	binOnce sync.Once
	binPath string
	binErr  error
	binOut  string
)

// testBinary 返回可执行文件路径；首次调用时执行 go build（可用 APIVAULT_TEST_BIN 覆盖）。
func testBinary(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("APIVAULT_TEST_BIN"); p != "" {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("APIVAULT_TEST_BIN=%s 不可用: %v", p, err)
		}
		return p
	}
	root := projectRoot(t)
	binOnce.Do(func() {
		name := "apivault"
		if runtime.GOOS == "windows" {
			name = "apivault.exe"
		}
		binPath = filepath.Join(root, "bin", name)
		if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
			binErr = err
			return
		}
		cmd := exec.Command("go", "build", "-o", binPath, "./cmd/apivault")
		cmd.Dir = root
		cmd.Env = append(baseEnv(), "CGO_ENABLED=0")
		out, err := cmd.CombinedOutput()
		binOut = string(out)
		binErr = err
	})
	if binErr != nil {
		t.Fatalf("构建 apivault 二进制失败: %v\n%s", binErr, binOut)
	}
	return binPath
}

// ---------------------------------------------------------------------------
// 随机数据与时间工具
// ---------------------------------------------------------------------------

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("crypto/rand 不可用: %v", err))
	}
	return b
}

func randomHex(nBytes int) string {
	return hex.EncodeToString(randomBytes(nBytes))
}

// randSuffix 返回 6 位十六进制随机后缀，用于隔离测试数据名称。
func randSuffix() string {
	return randomHex(3)
}

// newMasterKey 生成 base64(32 随机字节) 主密钥。
func newMasterKey() string {
	return base64.StdEncoding.EncodeToString(randomBytes(32))
}

// freePort 在 127.0.0.1 上申请一个空闲端口。
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("申请空闲端口失败: %v", err)
	}
	addr := l.Addr().(*net.TCPAddr)
	_ = l.Close()
	return addr.Port
}

func mustRFC3339(t *testing.T, label, v string) time.Time {
	t.Helper()
	if v == "" {
		t.Fatalf("%s 为空，期望 RFC3339 时间", label)
	}
	tm, err := time.Parse(time.RFC3339, v)
	if err != nil {
		t.Fatalf("%s=%q 不是合法 RFC3339 时间: %v", label, v, err)
	}
	return tm
}

func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// maskSecret 按契约计算脱敏值：rune 数 <= 8 返回 "****"，否则前 3 + "****" + 后 4。
func maskSecret(plain string) string {
	r := []rune(plain)
	if len(r) <= 8 {
		return "****"
	}
	return string(r[:3]) + "****" + string(r[len(r)-4:])
}

// ---------------------------------------------------------------------------
// 被测服务进程管理
// ---------------------------------------------------------------------------

type serverOpts struct {
	InitialAdminPassword string   // 非空时通过 APIVAULT_ADMIN_INITIAL_PASSWORD 直接完成初始化
	MasterKey            string   // 为空时随机生成
	DataDir              string   // 为空时创建临时目录并在测试结束时删除
	RateLimitRPM         int      // >0 时设置 APIVAULT_RATE_LIMIT_RPM
	RateLimitBurst       int      // >0 时设置 APIVAULT_RATE_LIMIT_BURST
	AllowedOrigins       []string // 非空时设置 APIVAULT_ALLOWED_MCP_ORIGINS
	CookieSecure         bool
	TrustProxy           bool
	LogLevel             string
	ExtraEnv             []string
}

type testServer struct {
	t         *testing.T
	BaseURL   string
	Host      string
	DataDir   string
	DBPath    string
	LogPath   string
	MasterKey string

	cmd     *exec.Cmd
	logFile *os.File
	exited  chan struct{}
	waitErr error
	ownDir  bool

	stopOnce sync.Once
}

func startServer(t *testing.T, opts serverOpts) *testServer {
	t.Helper()
	bin := testBinary(t)
	if opts.MasterKey == "" {
		opts.MasterKey = newMasterKey()
	}
	ownDir := false
	if opts.DataDir == "" {
		dir, err := os.MkdirTemp("", "apivault-qa-")
		if err != nil {
			t.Fatalf("创建临时数据目录失败: %v", err)
		}
		opts.DataDir = dir
		ownDir = true
	}
	port := freePort(t)
	host := fmt.Sprintf("127.0.0.1:%d", port)
	dbPath := filepath.Join(opts.DataDir, "apivault.db")
	logPath := filepath.Join(opts.DataDir, "server.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("打开服务日志文件失败: %v", err)
	}
	logLevel := opts.LogLevel
	if logLevel == "" {
		logLevel = "info"
	}
	env := baseEnv()
	env = append(env,
		"APIVAULT_LISTEN_ADDR="+host,
		"APIVAULT_DATA_DIR="+opts.DataDir,
		"APIVAULT_DB_PATH="+dbPath,
		"APIVAULT_MASTER_KEY="+opts.MasterKey,
		"APIVAULT_COOKIE_SECURE="+strconv.FormatBool(opts.CookieSecure),
		"APIVAULT_TRUST_PROXY="+strconv.FormatBool(opts.TrustProxy),
		"APIVAULT_LOG_LEVEL="+logLevel,
	)
	if opts.InitialAdminPassword != "" {
		env = append(env, "APIVAULT_ADMIN_INITIAL_PASSWORD="+opts.InitialAdminPassword)
	}
	if opts.RateLimitRPM > 0 {
		env = append(env, "APIVAULT_RATE_LIMIT_RPM="+strconv.Itoa(opts.RateLimitRPM))
	}
	if opts.RateLimitBurst > 0 {
		env = append(env, "APIVAULT_RATE_LIMIT_BURST="+strconv.Itoa(opts.RateLimitBurst))
	}
	if len(opts.AllowedOrigins) > 0 {
		env = append(env, "APIVAULT_ALLOWED_MCP_ORIGINS="+strings.Join(opts.AllowedOrigins, ","))
	}
	env = append(env, opts.ExtraEnv...)

	cmd := exec.Command(bin, "serve")
	cmd.Dir = opts.DataDir
	cmd.Env = env
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		t.Fatalf("启动服务进程失败: %v", err)
	}
	s := &testServer{
		t:         t,
		BaseURL:   "http://" + host,
		Host:      host,
		DataDir:   opts.DataDir,
		DBPath:    dbPath,
		LogPath:   logPath,
		MasterKey: opts.MasterKey,
		cmd:       cmd,
		logFile:   logFile,
		exited:    make(chan struct{}),
		ownDir:    ownDir,
	}
	go func() {
		s.waitErr = cmd.Wait()
		close(s.exited)
	}()
	t.Cleanup(s.Stop)
	s.waitReady(20 * time.Second)
	return s
}

func (s *testServer) waitReady(timeout time.Duration) {
	s.t.Helper()
	deadline := time.Now().Add(timeout)
	hc := &http.Client{Timeout: 1500 * time.Millisecond}
	for {
		select {
		case <-s.exited:
			s.t.Fatalf("服务进程提前退出（%v），日志：\n%s", s.waitErr, s.LogText())
		default:
		}
		resp, err := hc.Get(s.BaseURL + "/healthz")
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		if time.Now().After(deadline) {
			s.t.Fatalf("等待服务就绪超时（%s），日志：\n%s", timeout, s.LogText())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Stop 终止服务进程并清理其独占的临时目录；可重复调用。
func (s *testServer) Stop() {
	s.stopOnce.Do(func() {
		if s.cmd != nil && s.cmd.Process != nil {
			pid := s.cmd.Process.Pid
			if runtime.GOOS == "windows" {
				_ = exec.Command("taskkill", "/PID", strconv.Itoa(pid), "/T", "/F").Run()
			}
			_ = s.cmd.Process.Kill()
			select {
			case <-s.exited:
			case <-time.After(5 * time.Second):
			}
		}
		if s.logFile != nil {
			_ = s.logFile.Close()
		}
		if s.ownDir {
			removeDirRetry(s.DataDir)
		}
	})
}

func removeDirRetry(dir string) {
	for i := 0; i < 15; i++ {
		err := os.RemoveAll(dir)
		if err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// LogText 读取服务日志全文（进程运行中也可读）。
func (s *testServer) LogText() string {
	b, err := os.ReadFile(s.LogPath)
	if err != nil {
		return ""
	}
	return string(b)
}

// waitLogPattern 轮询日志直到匹配正则，返回子匹配。
func (s *testServer) waitLogPattern(t *testing.T, re *regexp.Regexp, timeout time.Duration) []string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if m := re.FindStringSubmatch(s.LogText()); m != nil {
			return m
		}
		select {
		case <-s.exited:
			t.Fatalf("等待日志模式 %q 时服务进程退出（%v），日志：\n%s", re.String(), s.waitErr, s.LogText())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待日志模式 %q 超时（%s），日志：\n%s", re.String(), timeout, s.LogText())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// ---------------------------------------------------------------------------
// HTTP 客户端与断言工具
// ---------------------------------------------------------------------------

type apiResp struct {
	Status int
	Header http.Header
	Body   []byte
}

func (r *apiResp) text() string { return string(r.Body) }

func (r *apiResp) String() string {
	b := string(r.Body)
	if len(b) > 900 {
		b = b[:900] + "...(截断)"
	}
	return fmt.Sprintf("HTTP %d body=%s", r.Status, b)
}

type apiClient struct {
	t    *testing.T
	base string
	hc   *http.Client
	csrf bool // 非 GET/HEAD/OPTIONS 请求自动携带 X-Requested-With: XMLHttpRequest
}

func newClient(t *testing.T, base string, csrf bool) *apiClient {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("创建 cookie jar 失败: %v", err)
	}
	return &apiClient{
		t:    t,
		base: base,
		csrf: csrf,
		hc:   &http.Client{Jar: jar, Timeout: 120 * time.Second},
	}
}

// withCSRF 返回共享同一 Cookie Jar 与连接池、但 CSRF 头开关不同的客户端视图。
func (c *apiClient) withCSRF(csrf bool) *apiClient {
	return &apiClient{t: c.t, base: c.base, hc: c.hc, csrf: csrf}
}

func (c *apiClient) tryRequest(method, path string, body any, headers map[string]string) (*apiResp, error) {
	var rdr io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		rdr = bytes.NewReader(b)
	case string:
		rdr = strings.NewReader(b)
	default:
		data, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("序列化请求体失败: %w", err)
		}
		rdr = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, c.base+path, rdr)
	if err != nil {
		return nil, err
	}
	if rdr != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if c.csrf && method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return &apiResp{Status: resp.StatusCode, Header: resp.Header.Clone(), Body: data}, nil
}

func (c *apiClient) doH(method, path string, body any, headers map[string]string) *apiResp {
	c.t.Helper()
	r, err := c.tryRequest(method, path, body, headers)
	if err != nil {
		c.t.Fatalf("%s %s 请求失败: %v", method, path, err)
	}
	return r
}

func (c *apiClient) do(method, path string, body any) *apiResp {
	c.t.Helper()
	return c.doH(method, path, body, nil)
}

func (c *apiClient) get(path string) *apiResp { return c.do("GET", path, nil) }
func (c *apiClient) post(path string, body any) *apiResp {
	return c.do("POST", path, body)
}
func (c *apiClient) put(path string, body any) *apiResp { return c.do("PUT", path, body) }
func (c *apiClient) patch(path string, body any) *apiResp {
	return c.do("PATCH", path, body)
}
func (c *apiClient) delete(path string) *apiResp { return c.do("DELETE", path, nil) }

func (c *apiClient) login(password string) *apiResp {
	return c.post("/api/v1/auth/login", map[string]any{"password": password})
}

func (c *apiClient) mustLogin(password string) *apiResp {
	c.t.Helper()
	r := c.login(password)
	r.expect(c.t, 200)
	return r
}

func (r *apiResp) expect(t *testing.T, status int) *apiResp {
	t.Helper()
	if r.Status != status {
		t.Fatalf("期望 HTTP %d，实际 %s", status, r)
	}
	return r
}

func (r *apiResp) decode(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(r.Body, v); err != nil {
		t.Fatalf("解析响应 JSON 失败: %v；%s", err, r)
	}
}

type errorEnvelope struct {
	Error *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// leakMarkers 是错误响应中不应出现的内部细节标记（堆栈 / SQL / 驱动错误等）。
var leakMarkers = []string{
	"goroutine ",
	"runtime error",
	"panic:",
	"sqlite",
	"syntax error",
	"insert into",
	"select ",
	"delete from",
	"update ",
	".go:",
}

func assertNoInternalLeak(t *testing.T, label, text string) {
	t.Helper()
	lower := strings.ToLower(text)
	for _, m := range leakMarkers {
		if strings.Contains(lower, m) {
			t.Fatalf("%s 泄露内部细节（命中 %q）: %s", label, m, truncateStr(text, 600))
		}
	}
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "...(截断)"
}

// expectError 断言状态码、统一错误体 {"error":{"code","message"}} 与可选错误码，并检查无内部细节泄露。
func expectError(t *testing.T, r *apiResp, status int, code string) {
	t.Helper()
	if r.Status != status {
		t.Fatalf("期望 HTTP %d（code=%s），实际 %s", status, code, r)
	}
	env := errorEnvelope{}
	if err := json.Unmarshal(r.Body, &env); err != nil || env.Error == nil || env.Error.Code == "" || env.Error.Message == "" {
		t.Fatalf("错误响应不符合 {error:{code,message}} 结构: %s", r)
	}
	if code != "" && env.Error.Code != code {
		t.Fatalf("期望错误码 %s，实际 %s；%s", code, env.Error.Code, r)
	}
	assertNoInternalLeak(t, "错误响应", r.text())
}

// assertNoSecrets 断言 haystack 中不出现任何 secret。
func assertNoSecrets(t *testing.T, label, haystack string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if s == "" {
			continue
		}
		if strings.Contains(haystack, s) {
			t.Fatalf("%s 中出现凭据明文（前缀 %q，长度 %d）", label, s[:minInt(len(s), 12)], len(s))
		}
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ---------------------------------------------------------------------------
// 领域辅助函数
// ---------------------------------------------------------------------------

type okResp struct {
	OK        bool   `json:"ok"`
	ExpiresAt string `json:"expires_at"`
	Token     string `json:"token"`
	Plaintext string `json:"plaintext"`
	Value     string `json:"value"`
	Value2    string `json:"value2"`
}

type authStatusResp struct {
	SetupComplete bool `json:"setup_complete"`
}

type listResp[T any] struct {
	Items    []T `json:"items"`
	Total    int `json:"total"`
	Page     int `json:"page"`
	PageSize int `json:"page_size"`
}

func queryEscape(s string) string { return url.QueryEscape(s) }

// newAdminTestServer 启动使用初始密码模式的实例并返回已登录的管理客户端。
func newAdminTestServer(t *testing.T) (*testServer, *apiClient) {
	t.Helper()
	srv := startServer(t, serverOpts{InitialAdminPassword: testAdminPassword})
	c := newClient(t, srv.BaseURL, true)
	c.mustLogin(testAdminPassword)
	return srv, c
}

// createTestService 创建服务并返回结果。
func createTestService(t *testing.T, c *apiClient, name string, extra map[string]any) model.Service {
	t.Helper()
	body := map[string]any{"name": name}
	for k, v := range extra {
		body[k] = v
	}
	r := c.post("/api/v1/services", body)
	r.expect(t, 201)
	var svc model.Service
	r.decode(t, &svc)
	if svc.ID <= 0 {
		t.Fatalf("创建服务返回的 id 非法: %s", r)
	}
	return svc
}

func getServiceDetail(t *testing.T, c *apiClient, id int64) model.Service {
	t.Helper()
	r := c.get(fmt.Sprintf("/api/v1/services/%d", id))
	r.expect(t, 200)
	var svc model.Service
	r.decode(t, &svc)
	return svc
}

func (c *apiClient) createEndpoint(serviceID int64, body map[string]any) model.Endpoint {
	c.t.Helper()
	r := c.post(fmt.Sprintf("/api/v1/services/%d/endpoints", serviceID), body)
	r.expect(c.t, 201)
	var ep model.Endpoint
	r.decode(c.t, &ep)
	return ep
}

func (c *apiClient) createCredential(serviceID int64, body map[string]any) model.Credential {
	c.t.Helper()
	r := c.post(fmt.Sprintf("/api/v1/services/%d/credentials", serviceID), body)
	r.expect(c.t, 201)
	var cred model.Credential
	r.decode(c.t, &cred)
	return cred
}

func (c *apiClient) createToken(name string) (model.Token, string, *apiResp) {
	c.t.Helper()
	r := c.post("/api/v1/tokens", map[string]any{"name": name})
	r.expect(c.t, 201)
	var out struct {
		Token     model.Token `json:"token"`
		Plaintext string      `json:"plaintext"`
	}
	r.decode(c.t, &out)
	return out.Token, out.Plaintext, r
}

func (c *apiClient) revealCredential(id int64) *apiResp {
	return c.post(fmt.Sprintf("/api/v1/credentials/%d/reveal", id), nil)
}

// fetchAllAudit 翻页拉取满足筛选条件的全部审计记录（page_size=100）。
func fetchAllAudit(t *testing.T, c *apiClient, query string) []model.AuditLog {
	t.Helper()
	var all []model.AuditLog
	for page := 1; page <= 200; page++ {
		q := fmt.Sprintf("page=%d&page_size=100", page)
		if query != "" {
			q += "&" + query
		}
		r := c.get("/api/v1/audit?" + q)
		r.expect(t, 200)
		var lr listResp[model.AuditLog]
		r.decode(t, &lr)
		all = append(all, lr.Items...)
		if len(lr.Items) == 0 || len(all) >= lr.Total {
			break
		}
	}
	return all
}

// auditRawAll 返回全部审计记录接口响应的原始 JSON 文本（用于全文检索敏感信息）。
func auditRawAll(t *testing.T, c *apiClient) string {
	t.Helper()
	var sb strings.Builder
	for page := 1; page <= 200; page++ {
		r := c.get(fmt.Sprintf("/api/v1/audit?page=%d&page_size=100", page))
		r.expect(t, 200)
		var lr listResp[model.AuditLog]
		r.decode(t, &lr)
		sb.Write(r.Body)
		sb.WriteByte('\n')
		if len(lr.Items) == 0 || page*100 >= lr.Total {
			break
		}
	}
	return sb.String()
}

// cookieValue 从客户端 Cookie Jar 中读取指定 Cookie 值。
func cookieValue(t *testing.T, c *apiClient, name string) string {
	t.Helper()
	u, err := url.Parse(c.base)
	if err != nil {
		t.Fatalf("解析 base URL 失败: %v", err)
	}
	for _, ck := range c.hc.Jar.Cookies(u) {
		if ck.Name == name {
			return ck.Value
		}
	}
	return ""
}

// setRawCookie 向客户端 Jar 中注入一个 Cookie（用于伪造/重放测试）。
func setRawCookie(t *testing.T, c *apiClient, name, value string) {
	t.Helper()
	u, err := url.Parse(c.base)
	if err != nil {
		t.Fatalf("解析 base URL 失败: %v", err)
	}
	c.hc.Jar.SetCookies(u, []*http.Cookie{{Name: name, Value: value, Path: "/"}})
}

func manyTags(n int) []string {
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf("标签%d", i))
	}
	return out
}

func sha256Raw(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

func sha256Hex(s string) string {
	return hex.EncodeToString(sha256Raw(s))
}

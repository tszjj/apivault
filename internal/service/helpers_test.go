package service

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"apivault/internal/apperr"
	"apivault/internal/model"
	"apivault/internal/store"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func testKey(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

type testEnv struct {
	t      *testing.T
	st     *store.Store
	svc    *Service
	clock  *fakeClock
	dbPath string
	key    []byte
}

func newTestEnv(t *testing.T, mutate ...func(*Config)) *testEnv {
	t.Helper()
	return openEnvAt(t, filepath.Join(t.TempDir(), "apivault.db"), testKey(0x11), mutate...)
}

func openEnvAt(t *testing.T, dbPath string, key []byte, mutate ...func(*Config)) *testEnv {
	t.Helper()
	st, err := store.Open(dbPath, 4)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	if _, err := st.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	clk := newFakeClock()
	cfg := Config{
		MasterKey:  key,
		SetupToken: "setup-token-123",
		AppVersion: "test-1.0",
		Now:        clk.Now,
		DBPath:     dbPath,
	}
	for _, f := range mutate {
		f(&cfg)
	}
	svc, err := New(st, cfg)
	if err != nil {
		t.Fatalf("service.New: %v", err)
	}
	return &testEnv{t: t, st: st, svc: svc, clock: clk, dbPath: dbPath, key: key}
}

func (e *testEnv) ctx() context.Context { return context.Background() }

func adminCaller() model.Caller {
	return model.Caller{SourceType: "admin", Name: "admin", RequestID: "req-admin-1"}
}

// adminCallerIP 返回带客户端 IP 的管理端调用者（登录限速按 IP 隔离时使用）。
func adminCallerIP(ip string) model.Caller {
	return model.Caller{SourceType: "admin", Name: "admin", RequestID: "req-admin-1", IP: ip}
}

func mcpCaller(name string, allowRead bool) model.Caller {
	return model.Caller{SourceType: "mcp", Name: name, TokenID: 1, AllowCredRead: allowRead, RequestID: "req-mcp-1", IP: "127.0.0.1"}
}

func (e *testEnv) setupAdmin() {
	e.t.Helper()
	if err := e.svc.Setup(e.ctx(), "setup-token-123", "AdminPass123!", adminCaller()); err != nil {
		e.t.Fatalf("Setup: %v", err)
	}
}

func wantAppErr(t *testing.T, err error, status int, code string) *apperr.Error {
	t.Helper()
	if err == nil {
		t.Fatalf("期望错误 %d %s，实际 nil", status, code)
	}
	ae, ok := apperr.As(err)
	if !ok {
		t.Fatalf("期望 *apperr.Error，实际 %T: %v", err, err)
	}
	if ae.HTTPStatus != status || (code != "" && ae.Code != code) {
		t.Fatalf("错误=%d %s (%s)，期望 %d %s", ae.HTTPStatus, ae.Code, ae.Message, status, code)
	}
	return ae
}

func (e *testEnv) auditRows() []model.AuditLog {
	e.t.Helper()
	items, _, err := e.svc.ListAudit(e.ctx(), adminCaller(), model.AuditFilter{Page: 1, PageSize: 100})
	if err != nil {
		e.t.Fatalf("ListAudit: %v", err)
	}
	return items
}

// auditContains 在所有审计字段（含摘要）中查找子串。
func (e *testEnv) auditContains(substr string) bool {
	for _, l := range e.auditRows() {
		if strings.Contains(l.Summary, substr) || strings.Contains(l.Action, substr) ||
			strings.Contains(l.ObjectID, substr) || strings.Contains(l.RequestID, substr) ||
			strings.Contains(l.SourceName, substr) || strings.Contains(l.ObjectType, substr) {
			return true
		}
	}
	return false
}

func (e *testEnv) countAudit(action string, status string) int {
	n := 0
	for _, l := range e.auditRows() {
		if l.Action == action && (status == "" || l.Status == status) {
			n++
		}
	}
	return n
}

func strPtr(s string) *string { return &s }
func boolPtr(b bool) *bool    { return &b }
func int64Ptr(v int64) *int64 { return &v }

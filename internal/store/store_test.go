package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"apivault/internal/migrate"
	"apivault/internal/model"
)

func openTestStore(t *testing.T, readPool int) (*Store, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "sub", "test.db")
	st, err := Open(dbPath, readPool)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, dbPath
}

func migratedStore(t *testing.T) (*Store, string) {
	t.Helper()
	st, p := openTestStore(t, 3)
	if _, err := st.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return st, p
}

func mustExec(t *testing.T, st *Store, query string, args ...any) {
	t.Helper()
	if _, err := st.Write().ExecContext(context.Background(), query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

func insertSampleService(t *testing.T, st *Store, name, website, docs, notes string, tags []string) int64 {
	t.Helper()
	ctx := context.Background()
	now := "2026-12-20T10:00:00Z"
	var id int64
	err := st.InTx(ctx, func(tx *sql.Tx) error {
		row := &ServiceRow{Name: name, NameKey: strings.ToLower(strings.TrimSpace(name)), Website: website, DocsURL: docs, Notes: notes, CreatedAt: now, UpdatedAt: now}
		i, err := st.InsertService(ctx, tx, row)
		if err != nil {
			return err
		}
		id = i
		return st.ReplaceServiceTags(ctx, tx, id, tags)
	})
	if err != nil {
		t.Fatalf("insertSampleService: %v", err)
	}
	return id
}

func TestOpenMigratePragmas(t *testing.T) {
	st, dbPath := openTestStore(t, 3)
	ctx := context.Background()

	if v, err := st.SchemaVersion(ctx); err != nil || v != 0 {
		t.Fatalf("新库 SchemaVersion=%d err=%v，期望 0", v, err)
	}
	applied, err := st.Migrate(ctx)
	if err != nil || applied != 2 {
		t.Fatalf("Migrate applied=%d err=%v，期望 2", applied, err)
	}
	if v, err := st.SchemaVersion(ctx); err != nil || v != 2 {
		t.Fatalf("SchemaVersion=%d err=%v，期望 2", v, err)
	}
	if applied, err := st.Migrate(ctx); err != nil || applied != 0 {
		t.Fatalf("重复 Migrate applied=%d err=%v，期望 0", applied, err)
	}

	// 全部表存在
	for _, tbl := range []string{"schema_migrations", "services", "service_tags", "endpoints", "credentials", "mcp_tokens", "audit_logs", "sessions", "settings"} {
		var n int
		if err := st.Read().QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, tbl).Scan(&n); err != nil || n != 1 {
			t.Errorf("表 %s 不存在: n=%d err=%v", tbl, n, err)
		}
	}

	// 写连接 PRAGMA
	var journal string
	if err := st.Write().QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&journal); err != nil || strings.ToLower(journal) != "wal" {
		t.Errorf("journal_mode=%q err=%v，期望 wal", journal, err)
	}
	var fk, busy, sync int
	if err := st.Write().QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk); err != nil || fk != 1 {
		t.Errorf("写连接 foreign_keys=%d err=%v，期望 1", fk, err)
	}
	if err := st.Write().QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&busy); err != nil || busy != 5000 {
		t.Errorf("写连接 busy_timeout=%d err=%v，期望 5000", busy, err)
	}
	if err := st.Write().QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&sync); err != nil || sync != 1 {
		t.Errorf("写连接 synchronous=%d err=%v，期望 1(NORMAL)", sync, err)
	}
	// 读连接 PRAGMA
	if err := st.Read().QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk); err != nil || fk != 1 {
		t.Errorf("读连接 foreign_keys=%d err=%v，期望 1", fk, err)
	}
	if err := st.Read().QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&journal); err != nil || strings.ToLower(journal) != "wal" {
		t.Errorf("读连接 journal_mode=%q err=%v，期望 wal", journal, err)
	}
	if st.ReadPoolSize() != 3 || st.DBPath() != dbPath {
		t.Errorf("DBPath/ReadPoolSize 异常: %q %d", st.DBPath(), st.ReadPoolSize())
	}
	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("数据库文件不存在: %v", err)
	}
	if _, err := Open("", 2); err == nil {
		t.Fatal("空路径应报错")
	}
	// 未迁移的新库不应产生备份文件
	entries, _ := os.ReadDir(filepath.Dir(dbPath))
	for _, e := range entries {
		if strings.Contains(e.Name(), ".bak") {
			t.Errorf("新库迁移不应产生备份: %s", e.Name())
		}
	}
}

func TestForeignKeyCascadeAndConstraints(t *testing.T) {
	st, _ := migratedStore(t)
	ctx := context.Background()

	// 服务 + 标签 + 端点 + 凭据
	var svcID int64
	err := st.InTx(ctx, func(tx *sql.Tx) error {
		id, err := st.InsertService(ctx, tx, &ServiceRow{Name: "Svc", NameKey: "svc", CreatedAt: "t0", UpdatedAt: "t0"})
		if err != nil {
			return err
		}
		svcID = id
		if err := st.ReplaceServiceTags(ctx, tx, id, []string{"a", "b"}); err != nil {
			return err
		}
		if _, err := st.InsertEndpoint(ctx, tx, &model.Endpoint{ServiceID: id, Name: "ep", Method: "GET", URL: "/x", CreatedAt: "t0", UpdatedAt: "t0"}); err != nil {
			return err
		}
		if _, err := st.InsertCredential(ctx, tx, &CredentialRow{ServiceID: id, Type: "key", Name: "c", Value1Ciphertext: []byte{1, 2, 3}, Value1Nonce: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}, Value2Ciphertext: []byte{4, 5, 6}, Value2Nonce: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}, KeyVersion: 1, CreatedAt: "t0", UpdatedAt: "t0"}); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatalf("准备数据失败: %v", err)
	}
	if eps, creds, err := countChildren(ctx, st, svcID); err != nil || eps != 1 || creds != 1 {
		t.Fatalf("子记录计数异常: eps=%d creds=%d err=%v", eps, creds, err)
	}
	if err := st.InTx(ctx, func(tx *sql.Tx) error { return st.DeleteService(ctx, tx, svcID) }); err != nil {
		t.Fatalf("DeleteService: %v", err)
	}
	if eps, creds, err := countChildren(ctx, st, svcID); err != nil || eps != 0 || creds != 0 {
		t.Fatalf("级联删除失败: eps=%d creds=%d err=%v", eps, creds, err)
	}
	var tagCount int
	if err := st.Read().QueryRowContext(ctx, `SELECT COUNT(*) FROM service_tags`).Scan(&tagCount); err != nil || tagCount != 0 {
		t.Fatalf("标签未级联删除: %d err=%v", tagCount, err)
	}

	// 唯一约束与 CHECK
	w := st.Write()
	_, err = st.InsertService(ctx, w, &ServiceRow{Name: "A", NameKey: "dup", CreatedAt: "t", UpdatedAt: "t"})
	if err != nil {
		t.Fatalf("插入服务失败: %v", err)
	}
	_, err = st.InsertService(ctx, w, &ServiceRow{Name: "B", NameKey: "dup", CreatedAt: "t", UpdatedAt: "t"})
	if !IsUniqueViolation(err) {
		t.Fatalf("重复 name_key 应为唯一冲突: %v", err)
	}
	dupID, _ := st.GetServiceByNameKey(ctx, st.Read(), "dup")
	if dupID == nil || dupID.ID == 0 {
		t.Fatal("GetServiceByNameKey 未找到")
	}
	if _, err := st.InsertEndpoint(ctx, w, &model.Endpoint{ServiceID: dupID.ID, Name: "e1", Method: "GET", URL: "/a", CreatedAt: "t", UpdatedAt: "t"}); err != nil {
		t.Fatalf("插入端点失败: %v", err)
	}
	if _, err := st.InsertEndpoint(ctx, w, &model.Endpoint{ServiceID: dupID.ID, Name: "e2", Method: "GET", URL: "/a", CreatedAt: "t", UpdatedAt: "t"}); !IsUniqueViolation(err) {
		t.Fatalf("重复端点应为唯一冲突: %v", err)
	}
	if _, err := st.InsertEndpoint(ctx, w, &model.Endpoint{ServiceID: dupID.ID, Name: "e3", Method: "TRACE", URL: "/a", CreatedAt: "t", UpdatedAt: "t"}); err == nil {
		t.Fatal("非法 method 应被 CHECK 拒绝")
	}
	if _, err := st.InsertEndpoint(ctx, w, &model.Endpoint{ServiceID: 99999, Name: "e4", Method: "GET", URL: "/a", CreatedAt: "t", UpdatedAt: "t"}); !IsForeignKeyViolation(err) {
		t.Fatalf("不存在服务的端点应触发外键错误: %v", err)
	}
	if _, err := st.InsertCredential(ctx, w, &CredentialRow{ServiceID: dupID.ID, Type: "oauth", Name: "c", Value2Ciphertext: []byte{1}, Value2Nonce: []byte{1}, KeyVersion: 1, CreatedAt: "t", UpdatedAt: "t"}); err == nil {
		t.Fatal("非法凭据类型应被 CHECK 拒绝")
	}
	if _, err := st.InsertCredential(ctx, w, &CredentialRow{ServiceID: 99999, Type: "key", Name: "c", Value2Ciphertext: []byte{1}, Value2Nonce: []byte{1}, KeyVersion: 1, CreatedAt: "t", UpdatedAt: "t"}); !IsForeignKeyViolation(err) {
		t.Fatalf("不存在服务的凭据应触发外键错误: %v", err)
	}
	if _, err := st.InsertToken(ctx, w, &TokenRow{Name: "t1", TokenPrefix: "avt_aaaa", TokenHash: []byte{1}, CreatedAt: "t"}); err != nil {
		t.Fatalf("插入 Token 失败: %v", err)
	}
	if _, err := st.InsertToken(ctx, w, &TokenRow{Name: "t2", TokenPrefix: "avt_aaaa", TokenHash: []byte{2}, CreatedAt: "t"}); !IsUniqueViolation(err) {
		t.Fatalf("重复 token_prefix 应为唯一冲突: %v", err)
	}
	if _, err := st.InsertAudit(ctx, w, &model.AuditLog{TS: "t", SourceType: "hacker", Action: "x"}); err == nil {
		t.Fatal("非法 source_type 应被 CHECK 拒绝")
	}
	if err := st.InsertSession(ctx, w, Session{IDHash: "h1", CreatedAt: "t", ExpiresAt: "t", LastSeenAt: "t"}); err != nil {
		t.Fatalf("插入会话失败: %v", err)
	}
	if err := st.InsertSession(ctx, w, Session{IDHash: "h1", CreatedAt: "t", ExpiresAt: "t", LastSeenAt: "t"}); err == nil {
		t.Fatal("重复会话主键应报错")
	}
}

func countChildren(ctx context.Context, st *Store, svcID int64) (int, int, error) {
	eps, err := st.CountEndpointsByService(ctx, st.Read(), svcID)
	if err != nil {
		return 0, 0, err
	}
	creds, err := st.CountCredentialsByService(ctx, st.Read(), svcID)
	if err != nil {
		return 0, 0, err
	}
	return eps, creds, nil
}

func TestInTxRollbackAndCommit(t *testing.T) {
	st, _ := migratedStore(t)
	ctx := context.Background()
	sentinel := errors.New("boom")
	err := st.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := st.InsertService(ctx, tx, &ServiceRow{Name: "Rollback", NameKey: "rollback", CreatedAt: "t", UpdatedAt: "t"}); err != nil {
			return err
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("InTx 应返回业务错误: %v", err)
	}
	if row, err := st.GetServiceByNameKey(ctx, st.Read(), "rollback"); err != nil || row != nil {
		t.Fatalf("回滚后不应存在记录: %+v err=%v", row, err)
	}
	if err := st.InTx(ctx, func(tx *sql.Tx) error {
		_, err := st.InsertService(ctx, tx, &ServiceRow{Name: "Commit", NameKey: "commit", CreatedAt: "t", UpdatedAt: "t"})
		return err
	}); err != nil {
		t.Fatalf("InTx commit: %v", err)
	}
	if row, err := st.GetServiceByNameKey(ctx, st.Read(), "commit"); err != nil || row == nil {
		t.Fatalf("提交后应存在记录: %+v err=%v", row, err)
	}
}

func TestVacuumInto(t *testing.T) {
	st, dbPath := migratedStore(t)
	ctx := context.Background()
	insertSampleService(t, st, "BackupSvc", "", "", "", []string{"x"})

	out := filepath.Join(t.TempDir(), "nested", "snap.db")
	if err := st.VacuumInto(ctx, out); err != nil {
		t.Fatalf("VacuumInto: %v", err)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("备份文件不存在: %v", err)
	}
	// 覆盖已有备份
	if err := st.VacuumInto(ctx, out); err != nil {
		t.Fatalf("覆盖备份失败: %v", err)
	}
	// 打开备份验证数据
	bak, err := Open(out, 1)
	if err != nil {
		t.Fatalf("打开备份失败: %v", err)
	}
	defer bak.Close()
	row, err := bak.GetServiceByNameKey(ctx, bak.Read(), "backupsvc")
	if err != nil || row == nil || row.Name != "BackupSvc" {
		t.Fatalf("备份中数据异常: %+v err=%v", row, err)
	}
	if err := st.VacuumInto(ctx, dbPath); err == nil {
		t.Fatal("备份路径与数据库相同时应报错")
	}
	if err := st.VacuumInto(ctx, ""); err == nil {
		t.Fatal("空备份路径应报错")
	}
}

func TestChooseBackupPathAndHasData(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "a.db")
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	base := db + ".pre-v1.bak"
	if got := chooseBackupPath(db, 1, now); got != base {
		t.Fatalf("首次备份路径=%q，期望 %q", got, base)
	}
	if err := os.WriteFile(base, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	second := db + ".pre-v1-20261220T100000.bak"
	if got := chooseBackupPath(db, 1, now); got != second {
		t.Fatalf("已存在时备份路径=%q，期望 %q", got, second)
	}
	if err := os.WriteFile(second, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	third := db + ".pre-v1-20261220T100000-2.bak"
	if got := chooseBackupPath(db, 1, now); got != third {
		t.Fatalf("再次冲突时备份路径=%q，期望 %q", got, third)
	}

	st, _ := migratedStore(t)
	ctx := context.Background()
	if has, err := st.hasData(ctx); err != nil || has {
		t.Fatalf("空库 hasData=%v err=%v，期望 false", has, err)
	}
	insertSampleService(t, st, "HasData", "", "", "", nil)
	if has, err := st.hasData(ctx); err != nil || !has {
		t.Fatalf("有数据 hasData=%v err=%v，期望 true", has, err)
	}
}

func TestListServicesFilters(t *testing.T) {
	st, _ := migratedStore(t)
	ctx := context.Background()
	s1 := insertSampleService(t, st, "Alpha API", "https://alpha.example", "https://docs.alpha.example", "支付相关", []string{"pay", "core"})
	s2 := insertSampleService(t, st, "Beta 100% Real", "", "", "nothing", []string{"beta"})
	s3 := insertSampleService(t, st, "Gamma", "", "", "", nil)
	// 端点与凭据（用于搜索与到期）
	w := st.Write()
	epSvc1 := &model.Endpoint{ServiceID: s1, Name: "Create Order", Method: "POST", URL: "/v1/orders", CreatedAt: "t", UpdatedAt: "t"}
	if _, err := st.InsertEndpoint(ctx, w, &model.Endpoint{ServiceID: s2, Name: "Ping", Method: "GET", URL: "https://beta.example/ping", CreatedAt: "t", UpdatedAt: "t"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.InsertEndpoint(ctx, w, epSvc1); err != nil {
		t.Fatal(err)
	}
	exp := "2026-12-25T00:00:00Z"
	if _, err := st.InsertCredential(ctx, w, &CredentialRow{ServiceID: s3, Type: "key", Name: "k", Value2Ciphertext: []byte{1}, Value2Nonce: make([]byte, 12), KeyVersion: 1, ExpiresAt: &exp, CreatedAt: "t", UpdatedAt: "t"}); err != nil {
		t.Fatal(err)
	}

	threshold := "2026-12-27T00:00:00Z"
	list := func(f ServiceFilter) ([]ServiceListRow, int) {
		f.ExpiringBefore = threshold
		if f.Limit == 0 {
			f.Limit = 50
		}
		rows, total, err := st.ListServices(ctx, st.Read(), f)
		if err != nil {
			t.Fatalf("ListServices: %v", err)
		}
		return rows, total
	}

	// 无过滤
	rows, total := list(ServiceFilter{})
	if total != 3 || len(rows) != 3 {
		t.Fatalf("无过滤 total=%d len=%d", total, len(rows))
	}
	// 排序：updated_at 相同（"t"）→ id DESC
	if rows[0].ID != s3 || rows[1].ID != s2 || rows[2].ID != s1 {
		t.Errorf("排序异常: %d %d %d", rows[0].ID, rows[1].ID, rows[2].ID)
	}
	// 计数与到期
	for _, r := range rows {
		switch r.ID {
		case s1:
			if r.EndpointCount != 1 || r.CredentialCount != 0 || r.Expiring {
				t.Errorf("s1 聚合异常: %+v", r)
			}
		case s2:
			if r.EndpointCount != 1 || r.CredentialCount != 0 || r.Expiring {
				t.Errorf("s2 聚合异常: %+v", r)
			}
		case s3:
			if r.EndpointCount != 0 || r.CredentialCount != 1 || !r.Expiring {
				t.Errorf("s3 聚合异常: %+v", r)
			}
		}
	}

	cases := []struct {
		name  string
		query string
		tag   string
		want  int
	}{
		{"按名称", "alpha", "", 1},
		{"按官网", "alpha.example", "", 1},
		{"按文档", "docs.alpha", "", 1},
		{"按备注", "支付", "", 1},
		{"按标签", "core", "", 1},
		{"按端点名", "create order", "", 1},
		{"按端点URL", "/v1/orders", "", 1},
		{"按端点URL(跨服务)", "beta.example", "", 1},
		{"标签精确", "", "pay", 1},
		{"标签不存在", "", "nope", 0},
		{"LIKE 通配符转义 %", "%", "", 1},
		{"LIKE 通配符转义 _", "_", "", 0},
		{"无匹配", "zzz", "", 0},
	}
	for _, c := range cases {
		rows, total := list(ServiceFilter{Query: c.query, Tag: c.tag})
		if total != c.want || len(rows) != c.want {
			t.Errorf("%s: total=%d len=%d，期望 %d", c.name, total, len(rows), c.want)
		}
	}

	// 分页
	rows, total = list(ServiceFilter{Limit: 1, Offset: 1})
	if total != 3 || len(rows) != 1 || rows[0].ID != s2 {
		t.Errorf("分页异常: total=%d len=%d", total, len(rows))
	}

	// 标签统计
	counts, err := st.ListTagCounts(ctx, st.Read())
	if err != nil || len(counts) != 3 {
		t.Fatalf("ListTagCounts: %v %+v", err, counts)
	}
	// beta / core / pay 各 1 次，按字母序
	if counts[0].Tag != "beta" || counts[1].Tag != "core" || counts[2].Tag != "pay" {
		t.Errorf("标签统计排序异常: %+v", counts)
	}

	// 批量标签
	tagMap, err := st.TagsForServices(ctx, st.Read(), []int64{s1, s3})
	if err != nil {
		t.Fatal(err)
	}
	if len(tagMap[s1]) != 2 || tagMap[s1][0] != "pay" || len(tagMap[s3]) != 0 {
		t.Errorf("TagsForServices 异常: %+v", tagMap)
	}
}

func TestTokensSessionsSettingsAuditCRUD(t *testing.T) {
	st, _ := migratedStore(t)
	ctx := context.Background()
	w := st.Write()

	// 设置
	if _, ok, err := st.GetSetting(ctx, st.Read(), "k"); err != nil || ok {
		t.Fatalf("不存在设置项: ok=%v err=%v", ok, err)
	}
	if err := st.SetSetting(ctx, st.Write(), "k", "v1", "t1"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(ctx, st.Write(), "k", "v2", "t2"); err != nil {
		t.Fatal(err)
	}
	if v, ok, err := st.GetSetting(ctx, st.Read(), "k"); err != nil || !ok || v != "v2" {
		t.Fatalf("GetSetting=%q ok=%v err=%v", v, ok, err)
	}

	// 会话
	if err := st.InsertSession(ctx, w, Session{IDHash: "h1", CreatedAt: "2026-12-20T10:00:00Z", ExpiresAt: "2026-12-20T22:00:00Z", LastSeenAt: "2026-12-20T10:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertSession(ctx, w, Session{IDHash: "h2", CreatedAt: "2026-12-20T10:00:00Z", ExpiresAt: "2026-12-20T12:00:00Z", LastSeenAt: "2026-12-20T10:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	sess, err := st.GetSession(ctx, st.Read(), "h1")
	if err != nil || sess == nil || sess.ExpiresAt != "2026-12-20T22:00:00Z" {
		t.Fatalf("GetSession: %+v err=%v", sess, err)
	}
	if sess, err := st.GetSession(ctx, st.Read(), "missing"); err != nil || sess != nil {
		t.Fatalf("不存在的会话应返回 nil: %+v err=%v", sess, err)
	}
	if err := st.UpdateSession(ctx, st.Write(), "h1", "2026-12-20T11:00:00Z", "2026-12-20T13:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if sess, _ = st.GetSession(ctx, st.Read(), "h1"); sess.LastSeenAt != "2026-12-20T11:00:00Z" || sess.ExpiresAt != "2026-12-20T13:00:00Z" {
		t.Fatalf("UpdateSession 未生效: %+v", sess)
	}
	if err := st.DeleteSessionsExcept(ctx, st.Write(), "h1"); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.CountSessions(ctx, st.Read()); n != 1 {
		t.Fatalf("DeleteSessionsExcept 后会话数=%d，期望 1", n)
	}
	if err := st.DeleteExpiredSessions(ctx, st.Write(), "2026-12-20T13:00:00Z", "2026-12-20T10:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.CountSessions(ctx, st.Read()); n != 0 {
		t.Fatalf("DeleteExpiredSessions 后会话数=%d，期望 0", n)
	}
	if err := st.DeleteSession(ctx, st.Write(), "not-exist"); err != nil {
		t.Fatalf("删除不存在会话不应报错: %v", err)
	}

	// Token
	id, err := st.InsertToken(ctx, w, &TokenRow{Name: "agent", TokenPrefix: "avt_1234", TokenHash: []byte{9, 9}, CreatedAt: "2026-12-20T10:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := st.GetTokenByPrefix(ctx, st.Read(), "avt_1234")
	if err != nil || tok == nil || tok.ID != id || tok.AllowCredRead || tok.LastUsedAt != nil || tok.RevokedAt != nil {
		t.Fatalf("GetTokenByPrefix: %+v err=%v", tok, err)
	}
	if tok, err := st.GetTokenByPrefix(ctx, st.Read(), "avt_none"); err != nil || tok != nil {
		t.Fatalf("不存在前缀应返回 nil: %+v err=%v", tok, err)
	}
	if err := st.UpdateToken(ctx, st.Write(), id, "agent2", true, true); err != nil {
		t.Fatal(err)
	}
	if tok, _ = st.GetTokenByID(ctx, st.Read(), id); tok == nil || tok.Name != "agent2" || !tok.AllowCredRead || !tok.AllowCredWrite {
		t.Fatalf("UpdateToken 未生效: %+v", tok)
	}
	if updated, err := st.TouchTokenLastUsed(ctx, st.Write(), id, "2026-12-20T10:00:00Z", "2026-12-20T09:59:50Z"); err != nil || !updated {
		t.Fatalf("首次 TouchTokenLastUsed 应更新: updated=%v err=%v", updated, err)
	}
	if updated, err := st.TouchTokenLastUsed(ctx, st.Write(), id, "2026-12-20T10:00:05Z", "2026-12-20T09:59:55Z"); err != nil || updated {
		t.Fatalf("10s 内节流不应更新: updated=%v err=%v", updated, err)
	}
	if updated, err := st.TouchTokenLastUsed(ctx, st.Write(), id, "2026-12-20T10:00:11Z", "2026-12-20T10:00:01Z"); err != nil || !updated {
		t.Fatalf("超过 10s 应更新: updated=%v err=%v", updated, err)
	}
	if tok, _ = st.GetTokenByID(ctx, st.Read(), id); tok.LastUsedAt == nil || *tok.LastUsedAt != "2026-12-20T10:00:11Z" {
		t.Fatalf("last_used_at 未更新: %+v", tok.LastUsedAt)
	}
	if changed, err := st.RevokeToken(ctx, st.Write(), id, "2026-12-20T10:01:00Z"); err != nil || !changed {
		t.Fatalf("RevokeToken 首次应变更: %v %v", changed, err)
	}
	if changed, err := st.RevokeToken(ctx, st.Write(), id, "2026-12-20T10:02:00Z"); err != nil || changed {
		t.Fatalf("重复 RevokeToken 不应变更: %v %v", changed, err)
	}
	if list, err := st.ListTokens(ctx, st.Read()); err != nil || len(list) != 1 || list[0].RevokedAt == nil {
		t.Fatalf("ListTokens: %+v err=%v", list, err)
	}
	if tok, _ = st.GetTokenByID(ctx, st.Read(), id); tok == nil {
		t.Fatal("GetTokenByID 未找到")
	}
	m := tok.ToModel()
	if m.ID != id || m.TokenPrefix != "avt_1234" || m.RevokedAt == nil {
		t.Fatalf("ToModel 异常: %+v", m)
	}

	// 审计
	for i, l := range []model.AuditLog{
		{TS: "2026-12-20T10:00:00Z", SourceType: "admin", SourceName: "admin", Action: "service.create", Summary: "a"},
		{TS: "2026-12-20T11:00:00Z", SourceType: "mcp", SourceName: "agent", Action: "mcp.search_apis", Summary: "b"},
		{TS: "2026-12-20T12:00:00Z", SourceType: "mcp", SourceName: "agent", Action: "mcp.get_api", Summary: "c"},
	} {
		l := l
		if _, err := st.InsertAudit(ctx, st.Write(), &l); err != nil {
			t.Fatalf("InsertAudit %d: %v", i, err)
		}
	}
	if items, total, err := st.ListAudit(ctx, st.Read(), AuditQuery{Limit: 10}); err != nil || total != 3 || len(items) != 3 || items[0].Action != "mcp.get_api" {
		t.Fatalf("ListAudit: total=%d items=%+v err=%v", total, items, err)
	}
	if items, total, _ := st.ListAudit(ctx, st.Read(), AuditQuery{SourceType: "mcp", Limit: 10}); total != 2 || len(items) != 2 {
		t.Fatalf("按来源筛选: total=%d", total)
	}
	if items, total, _ := st.ListAudit(ctx, st.Read(), AuditQuery{SourceName: "admin", Limit: 10}); total != 1 || len(items) != 1 {
		t.Fatalf("按来源名筛选: total=%d", total)
	}
	if items, total, _ := st.ListAudit(ctx, st.Read(), AuditQuery{Action: "mcp.search_apis", Limit: 10}); total != 1 || len(items) != 1 || items[0].Summary != "b" {
		t.Fatalf("按动作筛选: total=%d", total)
	}
	if _, total, _ := st.ListAudit(ctx, st.Read(), AuditQuery{From: "2026-12-20T11:00:00Z", To: "2026-12-20T12:00:00Z", Limit: 10}); total != 2 {
		t.Fatalf("按时间范围筛选: total=%d，期望 2", total)
	}
	if items, total, _ := st.ListAudit(ctx, st.Read(), AuditQuery{Limit: 1, Offset: 1}); total != 3 || len(items) != 1 || items[0].Action != "mcp.search_apis" {
		t.Fatalf("审计分页异常: total=%d items=%+v", total, items)
	}
}

func TestConcurrentReadWrite(t *testing.T) {
	st, _ := migratedStore(t)
	ctx := context.Background()
	svcID := insertSampleService(t, st, "Conc", "", "", "", []string{"t"})

	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			err := st.InTx(ctx, func(tx *sql.Tx) error {
				_, err := st.InsertEndpoint(ctx, tx, &model.Endpoint{ServiceID: svcID, Name: "e", Method: "GET", URL: "/c/" + string(rune('a'+n)), CreatedAt: "t", UpdatedAt: "t"})
				return err
			})
			if err != nil {
				errCh <- err
			}
		}(i)
	}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := st.GetServiceByID(ctx, st.Read(), svcID); err != nil {
				errCh <- err
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("并发读写错误: %v", err)
	}
	if n, err := st.CountEndpointsByService(ctx, st.Read(), svcID); err != nil || n != 8 {
		t.Fatalf("并发写入端点计数=%d err=%v，期望 8", n, err)
	}
}

func TestCredentialTwoValuesCRUD(t *testing.T) {
	st, _ := migratedStore(t)
	ctx := context.Background()
	svcID := insertSampleService(t, st, "DualCred", "", "", "", nil)
	row := &CredentialRow{
		ServiceID:        svcID,
		Type:             "key",
		Name:             "dual",
		Value1Ciphertext: []byte("value1-ciphertext"),
		Value1Nonce:      make([]byte, 12),
		Value2Ciphertext: []byte("value2-ciphertext"),
		Value2Nonce:      make([]byte, 12),
		KeyVersion:       1,
		CreatedAt:        "t0",
		UpdatedAt:        "t0",
	}
	if err := st.InTx(ctx, func(tx *sql.Tx) error {
		_, err := st.InsertCredential(ctx, tx, row)
		return err
	}); err != nil {
		t.Fatalf("InsertCredential: %v", err)
	}
	got, err := st.GetCredentialByID(ctx, st.Read(), row.ID)
	if err != nil || got == nil {
		t.Fatalf("GetCredentialByID: %+v err=%v", got, err)
	}
	if !bytes.Equal(got.Value1Ciphertext, row.Value1Ciphertext) || !bytes.Equal(got.Value2Ciphertext, row.Value2Ciphertext) {
		t.Fatalf("双值密文读写不一致: %+v", got)
	}

	// 仅保留第二值（bearer 或迁移遗留形态）
	row.Value1Ciphertext = nil
	row.Value1Nonce = nil
	row.Type = "bearer"
	if err := st.InTx(ctx, func(tx *sql.Tx) error { return st.UpdateCredential(ctx, tx, row) }); err != nil {
		t.Fatalf("UpdateCredential: %v", err)
	}
	got, err = st.GetCredentialByID(ctx, st.Read(), row.ID)
	if err != nil || got == nil {
		t.Fatalf("GetCredentialByID after update: %+v err=%v", got, err)
	}
	if len(got.Value1Ciphertext) != 0 || len(got.Value1Nonce) != 0 {
		t.Fatalf("第一值应已清空: %+v", got)
	}
	if !bytes.Equal(got.Value2Ciphertext, row.Value2Ciphertext) {
		t.Fatal("第二值不应被修改")
	}
	list, err := st.ListCredentialsByService(ctx, st.Read(), svcID)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListCredentialsByService: %v err=%v", list, err)
	}
}

func TestMigrateV1CredentialBecomesSecondValue(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")
	st, err := Open(dbPath, 2)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	ctx := context.Background()
	all, err := migrate.All()
	if err != nil || len(all) < 2 {
		t.Fatalf("migrate.All: %v", err)
	}
	if _, err := st.Write().ExecContext(ctx, all[0].SQL); err != nil {
		t.Fatalf("执行 0001: %v", err)
	}
	if _, err := st.Write().ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES(1, 't0')`); err != nil {
		t.Fatalf("记录版本 1: %v", err)
	}
	if _, err := st.Write().ExecContext(ctx, `INSERT INTO services(id, name, name_key, created_at, updated_at) VALUES(1, 'legacy', 'legacy', 't0', 't0')`); err != nil {
		t.Fatalf("插入旧服务: %v", err)
	}
	oldCT := []byte("legacy-api-key-ciphertext")
	oldNonce := make([]byte, 12)
	if _, err := st.Write().ExecContext(ctx,
		`INSERT INTO credentials(service_id, type, name, ciphertext, nonce, key_version, created_at, updated_at) VALUES(1, 'key', 'legacy', ?, ?, 1, 't0', 't0')`,
		oldCT, oldNonce); err != nil {
		t.Fatalf("插入旧凭据: %v", err)
	}
	applied, err := st.Migrate(ctx)
	if err != nil || applied != 1 {
		t.Fatalf("Migrate: applied=%d err=%v", applied, err)
	}
	var ct1, nonce1, ct2, nonce2 []byte
	err = st.Read().QueryRowContext(ctx, `SELECT value1_ciphertext, value1_nonce, value2_ciphertext, value2_nonce FROM credentials WHERE id = 1`).
		Scan(&ct1, &nonce1, &ct2, &nonce2)
	if err != nil {
		t.Fatalf("读取迁移后凭据: %v", err)
	}
	if len(ct1) != 0 || len(nonce1) != 0 {
		t.Fatalf("第一值应为空: ct=%x nonce=%x", ct1, nonce1)
	}
	if !bytes.Equal(ct2, oldCT) || !bytes.Equal(nonce2, oldNonce) {
		t.Fatalf("旧密文应原样成为第二值: ct=%x nonce=%x", ct2, nonce2)
	}
}

// Package store 提供 SQLite 仓储：写连接池（单连接）、读连接池、事务、迁移与备份。
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	sqlite "modernc.org/sqlite"

	"apivault/internal/migrate"
)

// DBTX 抽象 *sql.DB 与 *sql.Tx 的公共查询能力，便于仓储方法在事务内外复用。
type DBTX interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Store 持有数据库写连接池与读连接池。
type Store struct {
	write        *sql.DB
	read         *sql.DB
	dbPath       string
	readPoolSize int
}

const (
	// 写连接：WAL、外键、busy_timeout=5000、synchronous=NORMAL；事务立即加写锁避免升级死锁。
	writeDSNParams = "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)&_txlock=immediate"
	// 读连接：外键必须开启，busy_timeout 避免与写事务瞬时冲突。
	readDSNParams = "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
)

// Open 打开 SQLite 数据库：写池 MaxOpenConns(1)，读池 MaxOpenConns(readPoolSize)。
// 父目录不存在时自动创建；数据库文件权限 0600（Linux）。
func Open(dbPath string, readPoolSize int) (*Store, error) {
	dbPath = strings.TrimSpace(dbPath)
	if dbPath == "" {
		return nil, errors.New("数据库路径不能为空")
	}
	if readPoolSize <= 0 {
		readPoolSize = 4
	}
	dir := filepath.Dir(dbPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("创建数据目录失败: %w", err)
		}
	}
	// 预创建文件并收紧权限（SQLite 不会主动设置 0600）
	if f, err := os.OpenFile(dbPath, os.O_RDWR|os.O_CREATE, 0o600); err != nil {
		return nil, fmt.Errorf("打开数据库文件失败: %w", err)
	} else {
		_ = f.Close()
		_ = os.Chmod(dbPath, 0o600)
	}

	writeDB, err := sql.Open("sqlite", dbPath+writeDSNParams)
	if err != nil {
		return nil, fmt.Errorf("打开写连接失败: %w", err)
	}
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)
	writeDB.SetConnMaxLifetime(0)
	if err := writeDB.PingContext(context.Background()); err != nil {
		_ = writeDB.Close()
		return nil, fmt.Errorf("初始化写连接失败: %w", err)
	}

	readDB, err := sql.Open("sqlite", dbPath+readDSNParams)
	if err != nil {
		_ = writeDB.Close()
		return nil, fmt.Errorf("打开读连接失败: %w", err)
	}
	readDB.SetMaxOpenConns(readPoolSize)
	readDB.SetMaxIdleConns(readPoolSize)
	readDB.SetConnMaxLifetime(0)
	if err := readDB.PingContext(context.Background()); err != nil {
		_ = readDB.Close()
		_ = writeDB.Close()
		return nil, fmt.Errorf("初始化读连接失败: %w", err)
	}

	return &Store{write: writeDB, read: readDB, dbPath: dbPath, readPoolSize: readPoolSize}, nil
}

// Close 关闭读写连接池。
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	var firstErr error
	if s.read != nil {
		if err := s.read.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.write != nil {
		if err := s.write.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Read 返回读连接池。
func (s *Store) Read() DBTX { return s.read }

// Write 返回写连接池（单连接），用于事务外的单条写语句或补写审计。
func (s *Store) Write() DBTX { return s.write }

// DBPath 返回数据库文件路径。
func (s *Store) DBPath() string { return s.dbPath }

// ReadPoolSize 返回读连接池大小。
func (s *Store) ReadPoolSize() int { return s.readPoolSize }

// InTx 在写连接上执行事务：fn 返回错误则回滚，否则提交。
// 注意：fn 内只能使用传入的 tx，禁止再调用 Store.Write()/InTx/Read()（写池仅 1 个连接，会阻塞）。
func (s *Store) InTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.write.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback()
			panic(p)
		}
	}()
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		_ = tx.Rollback()
		return err
	}
	return nil
}

func (s *Store) tableExists(ctx context.Context, name string) (bool, error) {
	var n int
	err := s.write.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&n)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// SchemaVersion 返回当前已应用的最新迁移版本；未初始化（无 schema_migrations）返回 0。
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	exists, err := s.tableExists(ctx, "schema_migrations")
	if err != nil {
		return 0, err
	}
	if !exists {
		return 0, nil
	}
	var v sql.NullInt64
	if err := s.write.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&v); err != nil {
		return 0, err
	}
	if !v.Valid {
		return 0, nil
	}
	return int(v.Int64), nil
}

// Migrate 按版本顺序执行未应用的迁移，返回本次应用的迁移数量。
// 若库已存在（存在 schema_migrations 表）且存在未应用迁移且库中已有数据，
// 执行前先用 VACUUM INTO 备份到 <db>.pre-v<当前版本>.bak（目标已存在则加时间戳后缀）。
func (s *Store) Migrate(ctx context.Context) (int, error) {
	all, err := migrate.All()
	if err != nil {
		return 0, err
	}
	latest := all[len(all)-1].Version
	cur, err := s.SchemaVersion(ctx)
	if err != nil {
		return 0, err
	}
	if cur > latest {
		return 0, fmt.Errorf("数据库版本 %d 高于程序支持的最新版本 %d，请升级程序", cur, latest)
	}
	if cur == latest {
		return 0, nil
	}

	exists, err := s.tableExists(ctx, "schema_migrations")
	if err != nil {
		return 0, err
	}
	if exists {
		hasData, err := s.hasData(ctx)
		if err != nil {
			return 0, err
		}
		if hasData {
			bak := chooseBackupPath(s.dbPath, cur, time.Now())
			if err := s.VacuumInto(ctx, bak); err != nil {
				return 0, fmt.Errorf("迁移前备份失败: %w", err)
			}
		}
	}

	applied := 0
	for _, m := range all {
		if m.Version <= cur {
			continue
		}
		nowStr := time.Now().UTC().Format(time.RFC3339)
		err := s.InTx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, m.SQL); err != nil {
				return fmt.Errorf("执行迁移 %s 失败: %w", m.Name, err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, m.Version, nowStr); err != nil {
				return fmt.Errorf("记录迁移 %s 失败: %w", m.Name, err)
			}
			return nil
		})
		if err != nil {
			return applied, err
		}
		applied++
	}
	return applied, nil
}

// hasData 判断业务表是否存在数据（表不存在等异常保守视为有数据）。
func (s *Store) hasData(ctx context.Context) (bool, error) {
	tables := []string{"services", "service_tags", "endpoints", "credentials", "mcp_tokens", "audit_logs", "sessions", "settings"}
	for _, tbl := range tables {
		var one int
		err := s.write.QueryRowContext(ctx, "SELECT 1 FROM "+tbl+" LIMIT 1").Scan(&one)
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			// 表不存在或查询异常：保守认为存在数据，触发备份
			return true, nil
		}
	}
	return false, nil
}

// chooseBackupPath 生成迁移前备份路径：<db>.pre-v<version>.bak，已存在则追加时间戳与序号。
func chooseBackupPath(dbPath string, version int, now time.Time) string {
	base := fmt.Sprintf("%s.pre-v%d.bak", dbPath, version)
	if _, err := os.Stat(base); errors.Is(err, os.ErrNotExist) {
		return base
	}
	ts := now.UTC().Format("20060102T150405")
	p := fmt.Sprintf("%s.pre-v%d-%s.bak", dbPath, version, ts)
	if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
		return p
	}
	for i := 2; ; i++ {
		c := fmt.Sprintf("%s.pre-v%d-%s-%d.bak", dbPath, version, ts, i)
		if _, err := os.Stat(c); errors.Is(err, os.ErrNotExist) {
			return c
		}
	}
}

// VacuumInto 使用 VACUUM INTO 生成一致的单文件快照。
// 目标文件已存在时会被覆盖；目标不能与当前数据库文件相同。
func (s *Store) VacuumInto(ctx context.Context, outPath string) error {
	outPath = strings.TrimSpace(outPath)
	if outPath == "" {
		return errors.New("备份输出路径不能为空")
	}
	absOut, err := filepath.Abs(outPath)
	if err != nil {
		return fmt.Errorf("备份路径无效: %w", err)
	}
	absDB, err := filepath.Abs(s.dbPath)
	if err != nil {
		return fmt.Errorf("数据库路径无效: %w", err)
	}
	if strings.EqualFold(absOut, absDB) {
		return errors.New("备份路径不能与数据库文件相同")
	}
	dir := filepath.Dir(outPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("创建备份目录失败: %w", err)
		}
	}
	if _, err := os.Stat(outPath); err == nil {
		if err := os.Remove(outPath); err != nil {
			return fmt.Errorf("无法覆盖已有备份文件: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("检查备份路径失败: %w", err)
	}
	// VACUUM INTO 的参数为路径表达式，单引号转义后以字面量传入
	stmt := "VACUUM INTO '" + strings.ReplaceAll(outPath, "'", "''") + "'"
	if _, err := s.write.ExecContext(ctx, stmt); err != nil {
		return fmt.Errorf("执行 VACUUM INTO 失败: %w", err)
	}
	_ = os.Chmod(outPath, 0o600)
	return nil
}

// IsUniqueViolation 判断错误是否为 SQLite 唯一约束冲突。
func IsUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	var se *sqlite.Error
	if errors.As(err, &se) {
		code := se.Code()
		if code == 2067 || code == 1555 { // SQLITE_CONSTRAINT_UNIQUE / SQLITE_CONSTRAINT_PRIMARYKEY
			return true
		}
		if code&0xff == 19 && strings.Contains(strings.ToUpper(se.Error()), "UNIQUE") {
			return true
		}
		return false
	}
	return strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// IsForeignKeyViolation 判断错误是否为 SQLite 外键约束冲突。
func IsForeignKeyViolation(err error) bool {
	if err == nil {
		return false
	}
	var se *sqlite.Error
	if errors.As(err, &se) {
		code := se.Code()
		if code == 787 { // SQLITE_CONSTRAINT_FOREIGNKEY
			return true
		}
		if code&0xff == 19 && strings.Contains(strings.ToUpper(se.Error()), "FOREIGN KEY") {
			return true
		}
		return false
	}
	return strings.Contains(err.Error(), "FOREIGN KEY constraint failed")
}

// inClause 构造 IN (?, ?, ...) 占位符与参数。
func inClause(ids []int64) (string, []any) {
	if len(ids) == 0 {
		return "", nil
	}
	var b strings.Builder
	args := make([]any, len(ids))
	for i, id := range ids {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString("?")
		args[i] = id
	}
	return b.String(), args
}

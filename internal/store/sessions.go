package store

import (
	"context"
	"database/sql"
	"errors"
)

// Session 是会话记录（仅存 Cookie 值的 SHA-256 十六进制摘要）。
type Session struct {
	IDHash     string
	CreatedAt  string
	ExpiresAt  string
	LastSeenAt string
}

// InsertSession 新增会话。
func (s *Store) InsertSession(ctx context.Context, q DBTX, sess Session) error {
	_, err := q.ExecContext(ctx,
		`INSERT INTO sessions(id_hash, created_at, expires_at, last_seen_at) VALUES(?, ?, ?, ?)`,
		sess.IDHash, sess.CreatedAt, sess.ExpiresAt, sess.LastSeenAt)
	return err
}

// GetSession 按摘要读取会话；不存在返回 (nil, nil)。
func (s *Store) GetSession(ctx context.Context, q DBTX, idHash string) (*Session, error) {
	sess := &Session{}
	err := q.QueryRowContext(ctx,
		`SELECT id_hash, created_at, expires_at, last_seen_at FROM sessions WHERE id_hash = ?`, idHash).
		Scan(&sess.IDHash, &sess.CreatedAt, &sess.ExpiresAt, &sess.LastSeenAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return sess, nil
}

// UpdateSession 刷新会话的 last_seen_at 与 expires_at。
func (s *Store) UpdateSession(ctx context.Context, q DBTX, idHash, lastSeenAt, expiresAt string) error {
	_, err := q.ExecContext(ctx,
		`UPDATE sessions SET last_seen_at = ?, expires_at = ? WHERE id_hash = ?`,
		lastSeenAt, expiresAt, idHash)
	return err
}

// DeleteSession 删除指定会话；不存在不报错。
func (s *Store) DeleteSession(ctx context.Context, q DBTX, idHash string) error {
	_, err := q.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash = ?`, idHash)
	return err
}

// DeleteSessionsExcept 删除除保留会话之外的全部会话（改密时使用）。
func (s *Store) DeleteSessionsExcept(ctx context.Context, q DBTX, keepHash string) error {
	_, err := q.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash <> ?`, keepHash)
	return err
}

// DeleteExpiredSessions 清理已过期会话：expires_at <= now 或 created_at <= absCutoff（绝对期已过）。
func (s *Store) DeleteExpiredSessions(ctx context.Context, q DBTX, now, absCutoff string) error {
	_, err := q.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ? OR created_at <= ?`, now, absCutoff)
	return err
}

// CountSessions 返回会话总数（测试与诊断用）。
func (s *Store) CountSessions(ctx context.Context, q DBTX) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions`).Scan(&n)
	return n, err
}

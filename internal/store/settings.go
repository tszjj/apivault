package store

import (
	"context"
	"database/sql"
	"errors"
)

// GetSetting 读取单个设置项；不存在时返回 ("", false, nil)。
func (s *Store) GetSetting(ctx context.Context, q DBTX, key string) (string, bool, error) {
	var v string
	err := q.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

// SetSetting 写入或更新设置项（UPSERT）。
func (s *Store) SetSetting(ctx context.Context, q DBTX, key, value, updatedAt string) error {
	_, err := q.ExecContext(ctx,
		`INSERT INTO settings(key, value, updated_at) VALUES(?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, updatedAt)
	return err
}

package store

import (
	"context"
	"database/sql"
	"errors"

	"apivault/internal/model"
)

// TokenRow 是 mcp_tokens 表的完整行（含 Token 哈希，仅供服务层内部使用）。
type TokenRow struct {
	ID             int64
	Name           string
	TokenPrefix    string
	TokenHash      []byte
	AllowCredRead  bool
	AllowCredWrite bool
	CreatedAt      string
	LastUsedAt     *string
	RevokedAt      *string
}

// ToModel 转换为对外模型（不含哈希）。
func (r *TokenRow) ToModel() model.Token {
	return model.Token{
		ID:             r.ID,
		Name:           r.Name,
		TokenPrefix:    r.TokenPrefix,
		AllowCredRead:  r.AllowCredRead,
		AllowCredWrite: r.AllowCredWrite,
		CreatedAt:      r.CreatedAt,
		LastUsedAt:     r.LastUsedAt,
		RevokedAt:      r.RevokedAt,
	}
}

const tokenCols = `id, name, token_prefix, token_hash, allow_cred_read, allow_cred_write, created_at, last_used_at, revoked_at`

func scanTokenRow(sc interface{ Scan(dest ...any) error }) (*TokenRow, error) {
	r := &TokenRow{}
	var allowRead, allowWrite int
	var lastUsed, revoked sql.NullString
	if err := sc.Scan(&r.ID, &r.Name, &r.TokenPrefix, &r.TokenHash, &allowRead, &allowWrite, &r.CreatedAt, &lastUsed, &revoked); err != nil {
		return nil, err
	}
	r.AllowCredRead = allowRead != 0
	r.AllowCredWrite = allowWrite != 0
	if lastUsed.Valid {
		v := lastUsed.String
		r.LastUsedAt = &v
	}
	if revoked.Valid {
		v := revoked.String
		r.RevokedAt = &v
	}
	return r, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// InsertToken 插入 MCP Token 并返回自增 ID。
func (s *Store) InsertToken(ctx context.Context, q DBTX, r *TokenRow) (int64, error) {
	res, err := q.ExecContext(ctx,
		`INSERT INTO mcp_tokens(name, token_prefix, token_hash, allow_cred_read, allow_cred_write, created_at, last_used_at, revoked_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		r.Name, r.TokenPrefix, r.TokenHash, boolToInt(r.AllowCredRead), boolToInt(r.AllowCredWrite), r.CreatedAt, nullableString(r.LastUsedAt), nullableString(r.RevokedAt))
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	r.ID = id
	return id, nil
}

// GetTokenByID 按 ID 读取 Token；不存在返回 (nil, nil)。
func (s *Store) GetTokenByID(ctx context.Context, q DBTX, id int64) (*TokenRow, error) {
	row := q.QueryRowContext(ctx, `SELECT `+tokenCols+` FROM mcp_tokens WHERE id = ?`, id)
	r, err := scanTokenRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

// GetTokenByPrefix 按前缀读取 Token；不存在返回 (nil, nil)。
func (s *Store) GetTokenByPrefix(ctx context.Context, q DBTX, prefix string) (*TokenRow, error) {
	row := q.QueryRowContext(ctx, `SELECT `+tokenCols+` FROM mcp_tokens WHERE token_prefix = ?`, prefix)
	r, err := scanTokenRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

// UpdateToken 更新 Token 名称与凭据读写开关。
func (s *Store) UpdateToken(ctx context.Context, q DBTX, id int64, name string, allowRead, allowWrite bool) error {
	_, err := q.ExecContext(ctx,
		`UPDATE mcp_tokens SET name = ?, allow_cred_read = ?, allow_cred_write = ? WHERE id = ?`,
		name, boolToInt(allowRead), boolToInt(allowWrite), id)
	return err
}

// RevokeToken 软删除 Token：仅当尚未吊销时写入 revoked_at；返回是否发生状态变更。
func (s *Store) RevokeToken(ctx context.Context, q DBTX, id int64, revokedAt string) (bool, error) {
	res, err := q.ExecContext(ctx, `UPDATE mcp_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`, revokedAt, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// TouchTokenLastUsed 节流更新 last_used_at：仅当为空或 <= cutoff 时更新；返回是否更新。
func (s *Store) TouchTokenLastUsed(ctx context.Context, q DBTX, id int64, ts, cutoff string) (bool, error) {
	res, err := q.ExecContext(ctx,
		`UPDATE mcp_tokens SET last_used_at = ? WHERE id = ? AND (last_used_at IS NULL OR last_used_at <= ?)`,
		ts, id, cutoff)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// ListTokens 按 id 降序返回全部 Token。
func (s *Store) ListTokens(ctx context.Context, q DBTX) ([]TokenRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+tokenCols+` FROM mcp_tokens ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]TokenRow, 0)
	for rows.Next() {
		r, err := scanTokenRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

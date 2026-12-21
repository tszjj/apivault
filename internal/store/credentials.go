package store

import (
	"context"
	"database/sql"
	"errors"
)

// CredentialRow 是 credentials 表的完整行（含密文与 nonce，仅供服务层内部使用）。
//
// 凭据支持两个独立加密值：
//   - 第一值（secret）：SecretId / 用户名，可为空（bearer 类型或迁移遗留记录）；
//   - 第二值（secret2）：API Key / 密码 / Token，始终存在。
type CredentialRow struct {
	ID               int64
	ServiceID        int64
	Type             string
	Name             string
	Value1Ciphertext []byte
	Value1Nonce      []byte
	Value2Ciphertext []byte
	Value2Nonce      []byte
	KeyVersion       int
	ExpiresAt        *string
	Notes            string
	CreatedAt        string
	UpdatedAt        string
}

const credentialCols = `id, service_id, type, name, value1_ciphertext, value1_nonce, value2_ciphertext, value2_nonce, key_version, expires_at, notes, created_at, updated_at`

func scanCredentialRow(sc interface{ Scan(dest ...any) error }) (*CredentialRow, error) {
	r := &CredentialRow{}
	var expires sql.NullString
	if err := sc.Scan(
		&r.ID, &r.ServiceID, &r.Type, &r.Name,
		&r.Value1Ciphertext, &r.Value1Nonce, &r.Value2Ciphertext, &r.Value2Nonce,
		&r.KeyVersion, &expires, &r.Notes, &r.CreatedAt, &r.UpdatedAt,
	); err != nil {
		return nil, err
	}
	if expires.Valid {
		v := expires.String
		r.ExpiresAt = &v
	}
	return r, nil
}

// nullableBlob 把空切片规范化为 NULL，避免写入零长度 BLOB。
func nullableBlob(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

// InsertCredential 插入凭据并返回自增 ID。第二值必须非空，第一值可为空。
func (s *Store) InsertCredential(ctx context.Context, q DBTX, r *CredentialRow) (int64, error) {
	res, err := q.ExecContext(ctx,
		`INSERT INTO credentials(service_id, type, name, value1_ciphertext, value1_nonce, value2_ciphertext, value2_nonce, key_version, expires_at, notes, created_at, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ServiceID, r.Type, r.Name,
		nullableBlob(r.Value1Ciphertext), nullableBlob(r.Value1Nonce),
		r.Value2Ciphertext, r.Value2Nonce,
		r.KeyVersion, nullableString(r.ExpiresAt), r.Notes, r.CreatedAt, r.UpdatedAt)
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

// GetCredentialByID 按 ID 读取凭据（含密文）；不存在返回 (nil, nil)。
func (s *Store) GetCredentialByID(ctx context.Context, q DBTX, id int64) (*CredentialRow, error) {
	row := q.QueryRowContext(ctx, `SELECT `+credentialCols+` FROM credentials WHERE id = ?`, id)
	r, err := scanCredentialRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

// UpdateCredential 更新凭据字段（含两个值的密文/nonce/key_version）。
func (s *Store) UpdateCredential(ctx context.Context, q DBTX, r *CredentialRow) error {
	_, err := q.ExecContext(ctx,
		`UPDATE credentials SET type = ?, name = ?, value1_ciphertext = ?, value1_nonce = ?, value2_ciphertext = ?, value2_nonce = ?, key_version = ?, expires_at = ?, notes = ?, updated_at = ? WHERE id = ?`,
		r.Type, r.Name,
		nullableBlob(r.Value1Ciphertext), nullableBlob(r.Value1Nonce),
		r.Value2Ciphertext, r.Value2Nonce,
		r.KeyVersion, nullableString(r.ExpiresAt), r.Notes, r.UpdatedAt, r.ID)
	return err
}

// DeleteCredential 删除凭据。
func (s *Store) DeleteCredential(ctx context.Context, q DBTX, id int64) error {
	_, err := q.ExecContext(ctx, `DELETE FROM credentials WHERE id = ?`, id)
	return err
}

// ListCredentialsByService 按 id 升序返回服务的全部凭据（含密文）。
func (s *Store) ListCredentialsByService(ctx context.Context, q DBTX, serviceID int64) ([]CredentialRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+credentialCols+` FROM credentials WHERE service_id = ? ORDER BY id ASC`, serviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CredentialRow, 0)
	for rows.Next() {
		r, err := scanCredentialRow(rows)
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

// CountCredentialsByService 统计服务的凭据数量。
func (s *Store) CountCredentialsByService(ctx context.Context, q DBTX, serviceID int64) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM credentials WHERE service_id = ?`, serviceID).Scan(&n)
	return n, err
}

func nullableString(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}

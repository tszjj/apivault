package store

import (
	"context"
	"database/sql"
	"errors"

	"apivault/internal/model"
)

const endpointCols = `id, service_id, name, method, url, params_desc, notes, created_at, updated_at`

func scanEndpoint(sc interface{ Scan(dest ...any) error }) (*model.Endpoint, error) {
	e := &model.Endpoint{}
	if err := sc.Scan(&e.ID, &e.ServiceID, &e.Name, &e.Method, &e.URL, &e.ParamsDesc, &e.Notes, &e.CreatedAt, &e.UpdatedAt); err != nil {
		return nil, err
	}
	return e, nil
}

// InsertEndpoint 插入端点并返回自增 ID。
func (s *Store) InsertEndpoint(ctx context.Context, q DBTX, e *model.Endpoint) (int64, error) {
	res, err := q.ExecContext(ctx,
		`INSERT INTO endpoints(service_id, name, method, url, params_desc, notes, created_at, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ServiceID, e.Name, e.Method, e.URL, e.ParamsDesc, e.Notes, e.CreatedAt, e.UpdatedAt)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	e.ID = id
	return id, nil
}

// GetEndpointByID 按 ID 读取端点；不存在返回 (nil, nil)。
func (s *Store) GetEndpointByID(ctx context.Context, q DBTX, id int64) (*model.Endpoint, error) {
	row := q.QueryRowContext(ctx, `SELECT `+endpointCols+` FROM endpoints WHERE id = ?`, id)
	e, err := scanEndpoint(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return e, nil
}

// GetEndpointByKey 按幂等键 (service_id, method, url) 读取端点；不存在返回 (nil, nil)。
func (s *Store) GetEndpointByKey(ctx context.Context, q DBTX, serviceID int64, method, url string) (*model.Endpoint, error) {
	row := q.QueryRowContext(ctx, `SELECT `+endpointCols+` FROM endpoints WHERE service_id = ? AND method = ? AND url = ?`, serviceID, method, url)
	e, err := scanEndpoint(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return e, nil
}

// UpdateEndpoint 更新端点字段（按 ID）。
func (s *Store) UpdateEndpoint(ctx context.Context, q DBTX, e *model.Endpoint) error {
	_, err := q.ExecContext(ctx,
		`UPDATE endpoints SET name = ?, method = ?, url = ?, params_desc = ?, notes = ?, updated_at = ? WHERE id = ?`,
		e.Name, e.Method, e.URL, e.ParamsDesc, e.Notes, e.UpdatedAt, e.ID)
	return err
}

// DeleteEndpoint 删除端点。
func (s *Store) DeleteEndpoint(ctx context.Context, q DBTX, id int64) error {
	_, err := q.ExecContext(ctx, `DELETE FROM endpoints WHERE id = ?`, id)
	return err
}

// ListEndpointsByService 按 id 升序返回服务的全部端点。
func (s *Store) ListEndpointsByService(ctx context.Context, q DBTX, serviceID int64) ([]model.Endpoint, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+endpointCols+` FROM endpoints WHERE service_id = ? ORDER BY id ASC`, serviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.Endpoint, 0)
	for rows.Next() {
		e, err := scanEndpoint(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// CountEndpointsByService 统计服务的端点数量。
func (s *Store) CountEndpointsByService(ctx context.Context, q DBTX, serviceID int64) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM endpoints WHERE service_id = ?`, serviceID).Scan(&n)
	return n, err
}

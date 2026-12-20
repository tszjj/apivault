package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"apivault/internal/model"
)

// ServiceRow 是 services 表的完整行。
type ServiceRow struct {
	ID         int64
	Name       string
	NameKey    string
	Website    string
	ConsoleURL string
	DocsURL    string
	Notes      string
	CreatedAt  string
	UpdatedAt  string
}

// ServiceListRow 是列表查询行（含聚合计数与到期标记）。
type ServiceListRow struct {
	ID              int64
	Name            string
	Website         string
	ConsoleURL      string
	DocsURL         string
	Notes           string
	CreatedAt       string
	UpdatedAt       string
	EndpointCount   int
	CredentialCount int
	Expiring        bool
}

// ServiceFilter 是服务列表查询条件。
type ServiceFilter struct {
	Query          string // 关键词（已 trim）
	Tag            string // 标签精确匹配（已 trim）
	ExpiringBefore string // 到期阈值（UTC RFC3339），expires_at <= 该值视为临近到期
	Limit          int
	Offset         int
}

// escapeLike 转义 LIKE 通配符（配合 ESCAPE '\' 使用）。
func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// InsertService 插入服务并返回自增 ID。
func (s *Store) InsertService(ctx context.Context, q DBTX, r *ServiceRow) (int64, error) {
	res, err := q.ExecContext(ctx,
		`INSERT INTO services(name, name_key, website, console_url, docs_url, notes, created_at, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		r.Name, r.NameKey, r.Website, r.ConsoleURL, r.DocsURL, r.Notes, r.CreatedAt, r.UpdatedAt)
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

func scanServiceRow(sc interface{ Scan(dest ...any) error }) (*ServiceRow, error) {
	r := &ServiceRow{}
	if err := sc.Scan(&r.ID, &r.Name, &r.NameKey, &r.Website, &r.ConsoleURL, &r.DocsURL, &r.Notes, &r.CreatedAt, &r.UpdatedAt); err != nil {
		return nil, err
	}
	return r, nil
}

// GetServiceByID 按 ID 读取服务；不存在返回 (nil, nil)。
func (s *Store) GetServiceByID(ctx context.Context, q DBTX, id int64) (*ServiceRow, error) {
	row := q.QueryRowContext(ctx,
		`SELECT id, name, name_key, website, console_url, docs_url, notes, created_at, updated_at FROM services WHERE id = ?`, id)
	r, err := scanServiceRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

// GetServiceByNameKey 按 name_key 读取服务；不存在返回 (nil, nil)。
func (s *Store) GetServiceByNameKey(ctx context.Context, q DBTX, nameKey string) (*ServiceRow, error) {
	row := q.QueryRowContext(ctx,
		`SELECT id, name, name_key, website, console_url, docs_url, notes, created_at, updated_at FROM services WHERE name_key = ?`, nameKey)
	r, err := scanServiceRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

// UpdateService 更新服务字段（按 ID）。
func (s *Store) UpdateService(ctx context.Context, q DBTX, r *ServiceRow) error {
	_, err := q.ExecContext(ctx,
		`UPDATE services SET name = ?, name_key = ?, website = ?, console_url = ?, docs_url = ?, notes = ?, updated_at = ? WHERE id = ?`,
		r.Name, r.NameKey, r.Website, r.ConsoleURL, r.DocsURL, r.Notes, r.UpdatedAt, r.ID)
	return err
}

// DeleteService 删除服务（外键级联删除标签、端点、凭据）。
func (s *Store) DeleteService(ctx context.Context, q DBTX, id int64) error {
	_, err := q.ExecContext(ctx, `DELETE FROM services WHERE id = ?`, id)
	return err
}

// ListAllServices 按 id 升序返回全部服务（导出用）。
func (s *Store) ListAllServices(ctx context.Context, q DBTX) ([]ServiceRow, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT id, name, name_key, website, console_url, docs_url, notes, created_at, updated_at FROM services ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ServiceRow, 0)
	for rows.Next() {
		r, err := scanServiceRow(rows)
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

// ListServices 分页查询服务列表与总数，按 updated_at DESC, id DESC 排序。
func (s *Store) ListServices(ctx context.Context, q DBTX, f ServiceFilter) ([]ServiceListRow, int, error) {
	var conds []string
	var args []any
	if f.Query != "" {
		pattern := "%" + escapeLike(strings.ToLower(f.Query)) + "%"
		conds = append(conds, `(lower(s.name) LIKE ? ESCAPE '\'
			OR lower(s.website) LIKE ? ESCAPE '\'
			OR lower(s.docs_url) LIKE ? ESCAPE '\'
			OR lower(s.notes) LIKE ? ESCAPE '\'
			OR EXISTS (SELECT 1 FROM service_tags t WHERE t.service_id = s.id AND lower(t.tag) LIKE ? ESCAPE '\')
			OR EXISTS (SELECT 1 FROM endpoints e WHERE e.service_id = s.id AND (lower(e.name) LIKE ? ESCAPE '\' OR lower(e.url) LIKE ? ESCAPE '\')))`)
		for i := 0; i < 7; i++ {
			args = append(args, pattern)
		}
	}
	if f.Tag != "" {
		conds = append(conds, `EXISTS (SELECT 1 FROM service_tags t2 WHERE t2.service_id = s.id AND t2.tag = ?)`)
		args = append(args, f.Tag)
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM services s`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	query := `SELECT s.id, s.name, s.website, s.console_url, s.docs_url, s.notes, s.created_at, s.updated_at,
		(SELECT COUNT(*) FROM endpoints e WHERE e.service_id = s.id),
		(SELECT COUNT(*) FROM credentials c WHERE c.service_id = s.id),
		(SELECT EXISTS(SELECT 1 FROM credentials c2 WHERE c2.service_id = s.id AND c2.expires_at IS NOT NULL AND c2.expires_at <= ?))
		FROM services s` + where + ` ORDER BY s.updated_at DESC, s.id DESC LIMIT ? OFFSET ?`
	listArgs := make([]any, 0, len(args)+3)
	listArgs = append(listArgs, f.ExpiringBefore)
	listArgs = append(listArgs, args...)
	listArgs = append(listArgs, f.Limit, f.Offset)
	rows, err := q.QueryContext(ctx, query, listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]ServiceListRow, 0)
	for rows.Next() {
		var r ServiceListRow
		var expiring int
		if err := rows.Scan(&r.ID, &r.Name, &r.Website, &r.ConsoleURL, &r.DocsURL, &r.Notes, &r.CreatedAt, &r.UpdatedAt,
			&r.EndpointCount, &r.CredentialCount, &expiring); err != nil {
			return nil, 0, err
		}
		r.Expiring = expiring != 0
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

// ReplaceServiceTags 整体替换服务的标签集合。
func (s *Store) ReplaceServiceTags(ctx context.Context, q DBTX, serviceID int64, tags []string) error {
	if _, err := q.ExecContext(ctx, `DELETE FROM service_tags WHERE service_id = ?`, serviceID); err != nil {
		return err
	}
	for _, t := range tags {
		if _, err := q.ExecContext(ctx, `INSERT INTO service_tags(service_id, tag) VALUES(?, ?)`, serviceID, t); err != nil {
			return err
		}
	}
	return nil
}

// ListServiceTags 按插入顺序返回服务标签；无标签返回空切片（非 nil）。
func (s *Store) ListServiceTags(ctx context.Context, q DBTX, serviceID int64) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT tag FROM service_tags WHERE service_id = ? ORDER BY rowid ASC`, serviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]string, 0)
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// TagsForServices 批量返回多个服务的标签（按插入顺序）。
func (s *Store) TagsForServices(ctx context.Context, q DBTX, ids []int64) (map[int64][]string, error) {
	out := make(map[int64][]string, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	ph, args := inClause(ids)
	rows, err := q.QueryContext(ctx,
		`SELECT service_id, tag FROM service_tags WHERE service_id IN (`+ph+`) ORDER BY service_id ASC, rowid ASC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var sid int64
		var tag string
		if err := rows.Scan(&sid, &tag); err != nil {
			return nil, err
		}
		out[sid] = append(out[sid], tag)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ListTagCounts 统计标签使用次数，按数量降序、同数量按字母序。
func (s *Store) ListTagCounts(ctx context.Context, q DBTX) ([]model.TagCount, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT tag, COUNT(*) AS cnt FROM service_tags GROUP BY tag ORDER BY cnt DESC, tag ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.TagCount, 0)
	for rows.Next() {
		var tc model.TagCount
		if err := rows.Scan(&tc.Tag, &tc.ServiceCount); err != nil {
			return nil, err
		}
		out = append(out, tc)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

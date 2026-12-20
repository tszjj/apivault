package store

import (
	"context"
	"strings"

	"apivault/internal/model"
)

// AuditQuery 是审计日志查询条件（时间为 UTC RFC3339 字符串，含边界）。
type AuditQuery struct {
	From       string
	To         string
	SourceType string
	SourceName string
	Action     string
	Limit      int
	Offset     int
}

// InsertAudit 写入一条审计日志并返回自增 ID。
func (s *Store) InsertAudit(ctx context.Context, q DBTX, l *model.AuditLog) (int64, error) {
	res, err := q.ExecContext(ctx,
		`INSERT INTO audit_logs(ts, source_type, source_name, action, object_type, object_id, summary, status, duration_ms, request_id)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		l.TS, l.SourceType, l.SourceName, l.Action, l.ObjectType, l.ObjectID, l.Summary, l.Status, l.DurationMS, l.RequestID)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	l.ID = id
	return id, nil
}

// ListAudit 按条件筛选并分页返回审计日志（id DESC）与总数。
func (s *Store) ListAudit(ctx context.Context, q DBTX, f AuditQuery) ([]model.AuditLog, int, error) {
	var conds []string
	var args []any
	if f.From != "" {
		conds = append(conds, `ts >= ?`)
		args = append(args, f.From)
	}
	if f.To != "" {
		conds = append(conds, `ts <= ?`)
		args = append(args, f.To)
	}
	if f.SourceType != "" {
		conds = append(conds, `source_type = ?`)
		args = append(args, f.SourceType)
	}
	if f.SourceName != "" {
		conds = append(conds, `source_name = ?`)
		args = append(args, f.SourceName)
	}
	if f.Action != "" {
		conds = append(conds, `action = ?`)
		args = append(args, f.Action)
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	var total int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	listArgs := make([]any, 0, len(args)+2)
	listArgs = append(listArgs, args...)
	listArgs = append(listArgs, f.Limit, f.Offset)
	rows, err := q.QueryContext(ctx,
		`SELECT id, ts, source_type, source_name, action, object_type, object_id, summary, status, duration_ms, request_id
		 FROM audit_logs`+where+` ORDER BY id DESC LIMIT ? OFFSET ?`, listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]model.AuditLog, 0)
	for rows.Next() {
		var l model.AuditLog
		if err := rows.Scan(&l.ID, &l.TS, &l.SourceType, &l.SourceName, &l.Action, &l.ObjectType, &l.ObjectID, &l.Summary, &l.Status, &l.DurationMS, &l.RequestID); err != nil {
			return nil, 0, err
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

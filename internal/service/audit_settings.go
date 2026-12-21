package service

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"apivault/internal/apperr"
	"apivault/internal/audit"
	"apivault/internal/crypto"
	"apivault/internal/model"
	"apivault/internal/store"
)

// ListAudit 筛选并分页返回审计日志（按 id DESC）；时间条件为 RFC3339 含边界字符串比较。
func (s *Service) ListAudit(ctx context.Context, c model.Caller, f model.AuditFilter) ([]model.AuditLog, int, error) {
	page, pageSize, err := normalizePagination(f.Page, f.PageSize)
	if err != nil {
		return nil, 0, err
	}
	q := store.AuditQuery{
		SourceType: strings.TrimSpace(f.SourceType),
		SourceName: strings.TrimSpace(f.SourceName),
		Action:     strings.TrimSpace(f.Action),
		Limit:      pageSize,
		Offset:     (page - 1) * pageSize,
	}
	if q.SourceType != "" && q.SourceType != "admin" && q.SourceType != "mcp" && q.SourceType != "system" {
		return nil, 0, apperr.Validation("来源类型无效，仅支持 admin/mcp/system")
	}
	if v := strings.TrimSpace(f.From); v != "" {
		t, perr := time.Parse(time.RFC3339, v)
		if perr != nil {
			return nil, 0, apperr.Validation("开始时间格式无效，须为 RFC3339")
		}
		q.From = formatTS(t)
	}
	if v := strings.TrimSpace(f.To); v != "" {
		t, perr := time.Parse(time.RFC3339, v)
		if perr != nil {
			return nil, 0, apperr.Validation("结束时间格式无效，须为 RFC3339")
		}
		q.To = formatTS(t)
	}
	items, total, err := s.st.ListAudit(ctx, s.st.Read(), q)
	if err != nil {
		return nil, 0, apperr.Internal("服务器内部错误")
	}
	if items == nil {
		items = []model.AuditLog{}
	}
	return items, total, nil
}

// RecordAudit 补写审计日志（独立写路径）；TS 为空时填当前时间。
func (s *Service) RecordAudit(ctx context.Context, log *model.AuditLog) error {
	if log == nil {
		return apperr.Validation("审计日志不能为空")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	l := *log
	if l.TS == "" {
		l.TS = s.nowStr()
	}
	if l.Status == "" {
		l.Status = "ok"
	}
	if l.SourceType == "" {
		l.SourceType = "system"
	}
	switch l.SourceType {
	case "admin", "mcp", "system":
	default:
		return apperr.Validation("来源类型无效，仅支持 admin/mcp/system")
	}
	l.Summary = audit.Truncate(l.Summary, audit.MaxSummaryLen)
	if l.DurationMS < 0 {
		l.DurationMS = 0
	}
	if _, err := s.st.InsertAudit(ctx, s.st.Write(), &l); err != nil {
		return apperr.Internal("服务器内部错误")
	}
	log.ID = l.ID
	log.TS = l.TS
	log.Status = l.Status
	log.SourceType = l.SourceType
	log.Summary = l.Summary
	return nil
}

// GetSettings 返回当前设置（含 DBPath、SchemaVersion、AppVersion）。
func (s *Service) GetSettings(ctx context.Context) (model.Settings, error) {
	var out model.Settings
	days, err := s.expiryWarnDaysQ(ctx, s.st.Read())
	if err != nil {
		return out, apperr.Internal("服务器内部错误")
	}
	ver, err := s.st.SchemaVersion(ctx)
	if err != nil {
		return out, apperr.Internal("服务器内部错误")
	}
	dbPath := s.cfg.DBPath
	if strings.TrimSpace(dbPath) == "" {
		dbPath = s.st.DBPath()
	}
	return model.Settings{
		ExpiryWarnDays: days,
		DBPath:         dbPath,
		SchemaVersion:  ver,
		AppVersion:     s.cfg.AppVersion,
	}, nil
}

// UpdateSettings 更新到期提醒天数（1-365），写审计 settings.update。
func (s *Service) UpdateSettings(ctx context.Context, c model.Caller, expiryWarnDays int) (model.Settings, error) {
	start := time.Now()
	summary := fmt.Sprintf("expiry_warn_days=%d", expiryWarnDays)
	if expiryWarnDays < 1 || expiryWarnDays > 365 {
		err := apperr.Validation("到期提醒天数必须在 1-365 之间")
		s.auditFailure(ctx, c, "settings.update", "settings", "", summary, start, err)
		return model.Settings{}, err
	}
	err := s.st.InTx(ctx, func(tx *sql.Tx) error {
		if err := s.st.SetSetting(ctx, tx, settingExpiryWarnDays, strconv.Itoa(expiryWarnDays), s.nowStr()); err != nil {
			return err
		}
		return s.insertAdminAudit(ctx, tx, c, "settings.update", "settings", "", summary, start)
	})
	if err != nil {
		ae := toAppErr(err)
		s.auditFailure(ctx, c, "settings.update", "settings", "", summary, start, ae)
		return model.Settings{}, ae
	}
	out, gerr := s.GetSettings(ctx)
	if gerr != nil {
		return model.Settings{}, gerr
	}
	return out, nil
}

// Export 导出全部服务（含端点、标签）、设置与可选的凭据密文/nonce（base64）。
// 不导出 Token、会话、管理员、审计；导出写审计 data.export。
func (s *Service) Export(ctx context.Context, c model.Caller, includeCredentials bool) (*model.ExportData, error) {
	start := time.Now()
	data := &model.ExportData{
		SchemaVersion: exportSchemaVersion,
		ExportedAt:    s.nowStr(),
		AppVersion:    s.cfg.AppVersion,
		Services:      make([]model.ExportService, 0),
	}
	err := s.st.InTx(ctx, func(tx *sql.Tx) error {
		rows, err := s.st.ListAllServices(ctx, tx)
		if err != nil {
			return err
		}
		days, err := s.expiryWarnDaysQ(ctx, tx)
		if err != nil {
			return err
		}
		data.Settings = model.ExportSettings{ExpiryWarnDays: days}
		svcs := make([]model.ExportService, 0, len(rows))
		for _, r := range rows {
			tags, err := s.st.ListServiceTags(ctx, tx, r.ID)
			if err != nil {
				return err
			}
			if tags == nil {
				tags = []string{}
			}
			eps, err := s.st.ListEndpointsByService(ctx, tx, r.ID)
			if err != nil {
				return err
			}
			es := model.ExportService{
				Name:       r.Name,
				Website:    r.Website,
				ConsoleURL: r.ConsoleURL,
				DocsURL:    r.DocsURL,
				Notes:      r.Notes,
				Tags:       tags,
				Endpoints:  make([]model.ExportEndpoint, 0, len(eps)),
			}
			for _, e := range eps {
				es.Endpoints = append(es.Endpoints, model.ExportEndpoint{
					Name:       e.Name,
					Method:     e.Method,
					URL:        e.URL,
					ParamsDesc: e.ParamsDesc,
					Notes:      e.Notes,
				})
			}
			if includeCredentials {
				creds, err := s.st.ListCredentialsByService(ctx, tx, r.ID)
				if err != nil {
					return err
				}
				es.Credentials = make([]model.ExportCredential, 0, len(creds))
				for _, cr := range creds {
					es.Credentials = append(es.Credentials, model.ExportCredential{
						Type:        cr.Type,
						Name:        cr.Name,
						Ciphertext:  base64.StdEncoding.EncodeToString(cr.Value1Ciphertext),
						Nonce:       base64.StdEncoding.EncodeToString(cr.Value1Nonce),
						Ciphertext2: base64.StdEncoding.EncodeToString(cr.Value2Ciphertext),
						Nonce2:      base64.StdEncoding.EncodeToString(cr.Value2Nonce),
						KeyVersion:  cr.KeyVersion,
						ExpiresAt:   cr.ExpiresAt,
						Notes:       cr.Notes,
					})
				}
			}
			svcs = append(svcs, es)
		}
		data.Services = svcs
		summary := fmt.Sprintf("include_credentials=%t services=%d", includeCredentials, len(svcs))
		return s.insertAdminAudit(ctx, tx, c, "data.export", "data", "", summary, start)
	})
	if err != nil {
		ae := toAppErr(err)
		s.auditFailure(ctx, c, "data.export", "data", "", fmt.Sprintf("include_credentials=%t", includeCredentials), start, ae)
		return nil, ae
	}
	return data, nil
}

// Import 单事务全量覆盖导入：清空 services（级联端点/标签/凭据）后重建，并写入 expiry_warn_days。
// 凭据直接写入密文/nonce/key_version（不重新加密）；任一条目非法则整批回滚并返回 Validation。
// 不导入管理员、Token、会话、审计。
func (s *Service) Import(ctx context.Context, c model.Caller, data *model.ExportData) (ImportResult, error) {
	start := time.Now()
	var res ImportResult
	failSummary := "import rejected"
	if data != nil {
		failSummary = fmt.Sprintf("services=%d", len(data.Services))
	}
	if data == nil {
		err := apperr.Validation("导入数据不能为空")
		s.auditFailure(ctx, c, "data.import", "data", "", failSummary, start, err)
		return res, err
	}
	if err := validateImportData(data); err != nil {
		s.auditFailure(ctx, c, "data.import", "data", "", failSummary, start, err)
		return res, err
	}
	warnDays := data.Settings.ExpiryWarnDays
	if warnDays == 0 {
		warnDays = defaultExpiryWarnDays
	}
	nowStr := s.nowStr()
	err := s.st.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM services`); err != nil {
			return err
		}
		// 重置自增序列（sqlite_sequence 表存在时），使导入后的资产 ID 从 1 开始
		var seqExists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_sequence'`).Scan(&seqExists); err != nil {
			return err
		}
		if seqExists > 0 {
			if _, err := tx.ExecContext(ctx, `DELETE FROM sqlite_sequence WHERE name IN ('services','endpoints','credentials')`); err != nil {
				return err
			}
		}
		var svcCount, epCount, credCount int
		for _, svc := range data.Services {
			norm, err := validateServiceInput(ServiceInput{
				Name: svc.Name, Website: svc.Website, ConsoleURL: svc.ConsoleURL, DocsURL: svc.DocsURL, Notes: svc.Notes, Tags: svc.Tags,
			})
			if err != nil {
				return err
			}
			row := &store.ServiceRow{
				Name:       norm.Name,
				NameKey:    nameKey(norm.Name),
				Website:    norm.Website,
				ConsoleURL: norm.ConsoleURL,
				DocsURL:    norm.DocsURL,
				Notes:      norm.Notes,
				CreatedAt:  nowStr,
				UpdatedAt:  nowStr,
			}
			sid, err := s.st.InsertService(ctx, tx, row)
			if err != nil {
				if store.IsUniqueViolation(err) {
					return apperr.Validation("导入数据中存在重复的服务名称")
				}
				return err
			}
			if err := s.st.ReplaceServiceTags(ctx, tx, sid, norm.Tags); err != nil {
				return err
			}
			svcCount++
			for _, ep := range svc.Endpoints {
				enorm, err := validateEndpointInput(EndpointInput{
					Name: ep.Name, Method: ep.Method, URL: ep.URL, ParamsDesc: ep.ParamsDesc, Notes: ep.Notes,
				})
				if err != nil {
					return err
				}
				e := &model.Endpoint{
					ServiceID:  sid,
					Name:       enorm.Name,
					Method:     enorm.Method,
					URL:        enorm.URL,
					ParamsDesc: enorm.ParamsDesc,
					Notes:      enorm.Notes,
					CreatedAt:  nowStr,
					UpdatedAt:  nowStr,
				}
				if _, err := s.st.InsertEndpoint(ctx, tx, e); err != nil {
					if store.IsUniqueViolation(err) {
						return apperr.Validation("导入数据中存在重复的端点")
					}
					return err
				}
				epCount++
			}
			for _, cr := range svc.Credentials {
				ct1, has1, err := decodeB64Optional(cr.Ciphertext)
				if err != nil {
					return apperr.Validation("凭据第一值密文不是合法的 base64")
				}
				nonce1, has1Nonce, err := decodeB64Optional(cr.Nonce)
				if err != nil {
					return apperr.Validation("凭据第一值 nonce 不是合法的 base64")
				}
				if has1 != has1Nonce {
					return apperr.Validation("凭据第一值密文与 nonce 必须同时存在")
				}
				ct2, err := decodeB64(cr.Ciphertext2)
				if err != nil {
					return apperr.Validation("凭据第二值密文不是合法的 base64")
				}
				nonce2, err := decodeB64(cr.Nonce2)
				if err != nil {
					return apperr.Validation("凭据第二值 nonce 不是合法的 base64")
				}
				exp, err := normalizeImportExpiresAt(cr.ExpiresAt)
				if err != nil {
					return apperr.Validation("凭据到期时间格式无效")
				}
				kv := cr.KeyVersion
				if kv == 0 {
					kv = 1
				}
				row := &store.CredentialRow{
					ServiceID:        sid,
					Type:             strings.ToLower(strings.TrimSpace(cr.Type)),
					Name:             strings.TrimSpace(cr.Name),
					Value1Ciphertext: ct1,
					Value1Nonce:      nonce1,
					Value2Ciphertext: ct2,
					Value2Nonce:      nonce2,
					KeyVersion:       kv,
					ExpiresAt:        exp,
					Notes:            strings.TrimSpace(cr.Notes),
					CreatedAt:        nowStr,
					UpdatedAt:        nowStr,
				}
				if _, err := s.st.InsertCredential(ctx, tx, row); err != nil {
					return err
				}
				credCount++
			}
		}
		if err := s.st.SetSetting(ctx, tx, settingExpiryWarnDays, strconv.Itoa(warnDays), nowStr); err != nil {
			return err
		}
		summary := fmt.Sprintf("services=%d endpoints=%d credentials=%d expiry_warn_days=%d", svcCount, epCount, credCount, warnDays)
		if err := s.insertAdminAudit(ctx, tx, c, "data.import", "data", "", summary, start); err != nil {
			return err
		}
		res = ImportResult{Services: svcCount, Endpoints: epCount, Credentials: credCount}
		return nil
	})
	if err != nil {
		ae := toAppErr(err)
		s.auditFailure(ctx, c, "data.import", "data", "", failSummary, start, ae)
		return ImportResult{}, ae
	}
	return res, nil
}

// validateImportData 在写库前校验整批导入数据，任一条目非法返回 Validation。
func validateImportData(data *model.ExportData) error {
	if data.SchemaVersion != exportSchemaVersion {
		return apperr.Validation("不支持的导出数据版本，仅支持 schemaVersion=2")
	}
	if data.Settings.ExpiryWarnDays != 0 && (data.Settings.ExpiryWarnDays < 1 || data.Settings.ExpiryWarnDays > 365) {
		return apperr.Validation("到期提醒天数必须在 1-365 之间")
	}
	seen := make(map[string]struct{}, len(data.Services))
	for i, svc := range data.Services {
		prefix := fmt.Sprintf("第 %d 个服务", i+1)
		if _, err := validateServiceInput(ServiceInput{
			Name: svc.Name, Website: svc.Website, ConsoleURL: svc.ConsoleURL, DocsURL: svc.DocsURL, Notes: svc.Notes, Tags: svc.Tags,
		}); err != nil {
			return apperr.Validation(prefix + "校验失败: " + appErrMessage(err))
		}
		key := nameKey(svc.Name)
		if _, dup := seen[key]; dup {
			return apperr.Validation(prefix + "名称重复")
		}
		seen[key] = struct{}{}

		epSeen := make(map[string]struct{}, len(svc.Endpoints))
		for j, ep := range svc.Endpoints {
			enorm, err := validateEndpointInput(EndpointInput{
				Name: ep.Name, Method: ep.Method, URL: ep.URL, ParamsDesc: ep.ParamsDesc, Notes: ep.Notes,
			})
			if err != nil {
				return apperr.Validation(fmt.Sprintf("%s第 %d 个端点校验失败: %s", prefix, j+1, appErrMessage(err)))
			}
			ek := enorm.Method + "\x00" + enorm.URL
			if _, dup := epSeen[ek]; dup {
				return apperr.Validation(fmt.Sprintf("%s第 %d 个端点重复", prefix, j+1))
			}
			epSeen[ek] = struct{}{}
		}
		for j, cr := range svc.Credentials {
			cprefix := fmt.Sprintf("%s第 %d 个凭据", prefix, j+1)
			typ := strings.ToLower(strings.TrimSpace(cr.Type))
			switch typ {
			case "key", "bearer", "basic":
			default:
				return apperr.Validation(cprefix + "类型无效，仅支持 key/bearer/basic")
			}
			if n := utf8.RuneCountInString(strings.TrimSpace(cr.Name)); n < 1 || n > maxNameRunes {
				return apperr.Validation(cprefix + "名称长度必须在 1-100 个字符之间")
			}
			if utf8.RuneCountInString(strings.TrimSpace(cr.Notes)) > maxNotesRunes {
				return apperr.Validation(cprefix + "备注长度不能超过 4000 个字符")
			}
			ct1, has1, err := decodeB64Optional(cr.Ciphertext)
			if err != nil || (has1 && len(ct1) < 16) {
				return apperr.Validation(cprefix + "第一值密文无效")
			}
			nonce1, has1Nonce, err := decodeB64Optional(cr.Nonce)
			if err != nil || (has1Nonce && len(nonce1) != crypto.NonceSize) {
				return apperr.Validation(cprefix + "第一值 nonce 无效")
			}
			if has1 != has1Nonce {
				return apperr.Validation(cprefix + "第一值密文与 nonce 必须同时存在")
			}
			ct2, err := decodeB64(cr.Ciphertext2)
			if err != nil || len(ct2) < 16 {
				return apperr.Validation(cprefix + "第二值密文无效")
			}
			nonce2, err := decodeB64(cr.Nonce2)
			if err != nil || len(nonce2) != crypto.NonceSize {
				return apperr.Validation(cprefix + "第二值 nonce 无效")
			}
			if cr.KeyVersion < 0 || cr.KeyVersion > 255 {
				return apperr.Validation(cprefix + "keyVersion 无效")
			}
			if _, err := normalizeImportExpiresAt(cr.ExpiresAt); err != nil {
				return apperr.Validation(cprefix + "到期时间格式无效")
			}
		}
	}
	return nil
}

func appErrMessage(err error) string {
	if ae, ok := apperr.As(err); ok {
		return ae.Message
	}
	return "校验失败"
}

// decodeB64Optional 解码可选 base64 字段；空字符串返回 (nil, false, nil)。
func decodeB64Optional(s string) ([]byte, bool, error) {
	if strings.TrimSpace(s) == "" {
		return nil, false, nil
	}
	b, err := decodeB64(s)
	if err != nil {
		return nil, true, err
	}
	return b, true, nil
}

func decodeB64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("空值")
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return nil, errors.New("base64 解码失败")
}

// normalizeImportExpiresAt 规范化导入的到期时间：空值视为 nil；非空须为合法 RFC3339。
func normalizeImportExpiresAt(p *string) (*string, error) {
	if p == nil {
		return nil, nil
	}
	v := strings.TrimSpace(*p)
	if v == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return nil, err
	}
	n := formatTS(t)
	return &n, nil
}

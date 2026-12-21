package service

import (
	"context"
	"database/sql"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"apivault/internal/apperr"
	"apivault/internal/audit"
	"apivault/internal/model"
	"apivault/internal/store"
)

const (
	defaultMcpSearchLimit = 20
	maxMcpSearchLimit     = 100
)

// CredWriteForbiddenMsg 是 allow_cred_write 未开启时的统一提示文案。
const CredWriteForbiddenMsg = "该 Token 未获授权登记凭据（allow_cred_write 未开启）"

// McpSearch 搜索服务资产（不返回凭据信息）；无 keyword/tag 时返回最近更新的 limit 条。
// limit 传 0 或负数用默认 20，超 100 返回 Validation。每次调用写审计 mcp.search_apis。
func (s *Service) McpSearch(ctx context.Context, c model.Caller, keyword, tag string, limit int) ([]model.McpSearchItem, error) {
	start := time.Now()
	kw := strings.TrimSpace(keyword)
	tg := strings.TrimSpace(tag)
	lim := limit
	if lim <= 0 {
		lim = defaultMcpSearchLimit
	}
	summary := audit.Summarize(map[string]any{"keyword": kw, "tag": tg, "limit": lim})
	if utf8.RuneCountInString(kw) > maxNameRunes {
		err := apperr.Validation("keyword 长度不能超过 100 个字符")
		s.mcpAuditFailure(ctx, c, "mcp.search_apis", "", "", summary, start, err)
		return nil, err
	}
	if utf8.RuneCountInString(tg) > maxTagRunes {
		err := apperr.Validation("tag 长度不能超过 50 个字符")
		s.mcpAuditFailure(ctx, c, "mcp.search_apis", "", "", summary, start, err)
		return nil, err
	}
	if lim > maxMcpSearchLimit {
		err := apperr.Validation("limit 取值范围为 1-100")
		s.mcpAuditFailure(ctx, c, "mcp.search_apis", "", "", summary, start, err)
		return nil, err
	}
	var items []model.McpSearchItem
	err := s.st.InTx(ctx, func(tx *sql.Tx) error {
		warnDays, err := s.expiryWarnDaysQ(ctx, tx)
		if err != nil {
			return err
		}
		rows, _, err := s.st.ListServices(ctx, tx, store.ServiceFilter{
			Query:          kw,
			Tag:            tg,
			ExpiringBefore: s.expiryThreshold(warnDays),
			Limit:          lim,
			Offset:         0,
		})
		if err != nil {
			return err
		}
		ids := make([]int64, 0, len(rows))
		for _, r := range rows {
			ids = append(ids, r.ID)
		}
		tags, err := s.st.TagsForServices(ctx, tx, ids)
		if err != nil {
			return err
		}
		items = make([]model.McpSearchItem, 0, len(rows))
		for _, r := range rows {
			t := tags[r.ID]
			if t == nil {
				t = []string{}
			}
			items = append(items, model.McpSearchItem{
				ID:            r.ID,
				Name:          r.Name,
				Tags:          t,
				Website:       r.Website,
				DocsURL:       r.DocsURL,
				EndpointCount: r.EndpointCount,
				UpdatedAt:     r.UpdatedAt,
			})
		}
		return s.insertMcpAudit(ctx, tx, c, "mcp.search_apis", "", "", summary, start)
	})
	if err != nil {
		ae := toAppErr(err)
		s.mcpAuditFailure(ctx, c, "mcp.search_apis", "", "", summary, start, ae)
		return nil, ae
	}
	return items, nil
}

// McpGetAPI 按 id（优先）或名称（lower(trim)）获取服务详情。
// 明文开关仅由 c.AllowCredRead 决定：为 true 时对可解密凭据填充 Value 明文并返回 plaintextExposed=true。
// 每次调用写审计 mcp.get_api（摘要不含凭据明文）。
func (s *Service) McpGetAPI(ctx context.Context, c model.Caller, id *int64, name string) (*model.Service, bool, error) {
	start := time.Now()
	nm := strings.TrimSpace(name)
	params := map[string]any{}
	if id != nil {
		params["id"] = *id
	}
	if nm != "" {
		params["name"] = nm
	}
	summary := audit.Summarize(params)
	objID := ""
	if id != nil {
		objID = idStr(*id)
	}
	if id == nil && nm == "" {
		err := apperr.Validation("id 与 name 至少提供一个")
		s.mcpAuditFailure(ctx, c, "mcp.get_api", "service", objID, summary, start, err)
		return nil, false, err
	}
	if id != nil && *id <= 0 {
		err := apperr.Validation("id 必须为正整数")
		s.mcpAuditFailure(ctx, c, "mcp.get_api", "service", objID, summary, start, err)
		return nil, false, err
	}
	if utf8.RuneCountInString(nm) > maxNameRunes {
		err := apperr.Validation("name 长度不能超过 100 个字符")
		s.mcpAuditFailure(ctx, c, "mcp.get_api", "service", objID, summary, start, err)
		return nil, false, err
	}
	show := c.AllowCredRead
	var svc *model.Service
	exposed := false
	err := s.st.InTx(ctx, func(tx *sql.Tx) error {
		var row *store.ServiceRow
		var err error
		if id != nil {
			row, err = s.st.GetServiceByID(ctx, tx, *id)
		} else {
			row, err = s.st.GetServiceByNameKey(ctx, tx, nameKey(nm))
		}
		if err != nil {
			return err
		}
		if row == nil {
			return apperr.NotFound("未找到服务")
		}
		warnDays, err := s.expiryWarnDaysQ(ctx, tx)
		if err != nil {
			return err
		}
		detail, anyPlain, err := s.buildServiceDetail(ctx, tx, row, warnDays, show)
		if err != nil {
			return err
		}
		svc = detail
		exposed = show && anyPlain
		auditSummary := summary
		if exposed {
			auditSummary = audit.Truncate(summary+" credential_plaintext_read=true", audit.MaxSummaryLen)
		}
		return s.insertMcpAudit(ctx, tx, c, "mcp.get_api", "service", idStr(row.ID), auditSummary, start)
	})
	if err != nil {
		ae := toAppErr(err)
		s.mcpAuditFailure(ctx, c, "mcp.get_api", "service", objID, summary, start, ae)
		return nil, false, ae
	}
	return svc, exposed, nil
}

// McpAddService 幂等新增服务：按 name_key 已存在则返回已有完整服务（凭据脱敏）且 created=false，不覆盖。
// 每次调用写审计 mcp.add_service。
func (s *Service) McpAddService(ctx context.Context, c model.Caller, in McpAddServiceInput) (*model.Service, bool, error) {
	start := time.Now()
	summary := audit.Summarize(map[string]any{
		"name":        in.Name,
		"website":     in.Website,
		"console_url": in.ConsoleURL,
		"docs_url":    in.DocsURL,
		"notes":       in.Notes,
		"tags":        in.Tags,
	})
	norm, err := validateServiceInput(ServiceInput{
		Name:       in.Name,
		Website:    in.Website,
		ConsoleURL: in.ConsoleURL,
		DocsURL:    in.DocsURL,
		Notes:      in.Notes,
		Tags:       in.Tags,
	})
	if err != nil {
		s.mcpAuditFailure(ctx, c, "mcp.add_service", "service", "", summary, start, err)
		return nil, false, err
	}
	nowStr := s.nowStr()
	key := nameKey(norm.Name)
	var svc *model.Service
	created := false
	err = s.st.InTx(ctx, func(tx *sql.Tx) error {
		warnDays, err := s.expiryWarnDaysQ(ctx, tx)
		if err != nil {
			return err
		}
		existing, err := s.st.GetServiceByNameKey(ctx, tx, key)
		if err != nil {
			return err
		}
		if existing != nil {
			detail, _, err := s.buildServiceDetail(ctx, tx, existing, warnDays, false)
			if err != nil {
				return err
			}
			if err := s.insertMcpAudit(ctx, tx, c, "mcp.add_service", "service", idStr(existing.ID), summary, start); err != nil {
				return err
			}
			svc = detail
			created = false
			return nil
		}
		row := &store.ServiceRow{
			Name:       norm.Name,
			NameKey:    key,
			Website:    norm.Website,
			ConsoleURL: norm.ConsoleURL,
			DocsURL:    norm.DocsURL,
			Notes:      norm.Notes,
			CreatedAt:  nowStr,
			UpdatedAt:  nowStr,
		}
		id, err := s.st.InsertService(ctx, tx, row)
		if err != nil {
			if store.IsUniqueViolation(err) {
				// 并发创建：返回已存在记录
				existing, gerr := s.st.GetServiceByNameKey(ctx, tx, key)
				if gerr != nil {
					return gerr
				}
				if existing == nil {
					return err
				}
				detail, _, derr := s.buildServiceDetail(ctx, tx, existing, warnDays, false)
				if derr != nil {
					return derr
				}
				if aerr := s.insertMcpAudit(ctx, tx, c, "mcp.add_service", "service", idStr(existing.ID), summary, start); aerr != nil {
					return aerr
				}
				svc = detail
				created = false
				return nil
			}
			return err
		}
		row.ID = id
		if err := s.st.ReplaceServiceTags(ctx, tx, id, norm.Tags); err != nil {
			return err
		}
		if err := s.insertMcpAudit(ctx, tx, c, "mcp.add_service", "service", idStr(id), summary, start); err != nil {
			return err
		}
		svc = serviceRowToModel(row, norm.Tags)
		created = true
		return nil
	})
	if err != nil {
		ae := toAppErr(err)
		s.mcpAuditFailure(ctx, c, "mcp.add_service", "service", "", summary, start, ae)
		return nil, false, ae
	}
	return svc, created, nil
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// resolveServiceRef 按“服务名（lower(trim) 匹配 name_key）或纯数字 id”解析服务引用；
// 找不到返回 (nil, nil)，调用方决定如何报错。
func (s *Service) resolveServiceRef(ctx context.Context, q store.DBTX, ref string) (*store.ServiceRow, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, nil
	}
	var row *store.ServiceRow
	var err error
	if isAllDigits(ref) {
		if sid, perr := strconv.ParseInt(ref, 10, 64); perr == nil && sid > 0 {
			row, err = s.st.GetServiceByID(ctx, q, sid)
			if err != nil {
				return nil, err
			}
		}
	}
	if row == nil {
		row, err = s.st.GetServiceByNameKey(ctx, q, nameKey(ref))
		if err != nil {
			return nil, err
		}
	}
	return row, nil
}

// McpAddEndpoint 幂等新增端点：service 可传服务名或数字字符串 id；幂等键 (service_id, upper(method), trim(url))。
// 返回端点、所属服务名、是否新建；每次调用写审计 mcp.add_endpoint。
func (s *Service) McpAddEndpoint(ctx context.Context, c model.Caller, in McpAddEndpointInput) (*model.Endpoint, string, bool, error) {

	start := time.Now()
	summary := audit.Summarize(map[string]any{
		"service":     in.Service,
		"name":        in.Name,
		"method":      in.Method,
		"url":         in.URL,
		"params_desc": in.ParamsDesc,
		"notes":       in.Notes,
	})
	svcRef := strings.TrimSpace(in.Service)
	if svcRef == "" {
		err := apperr.Validation("service 不能为空")
		s.mcpAuditFailure(ctx, c, "mcp.add_endpoint", "endpoint", "", summary, start, err)
		return nil, "", false, err
	}
	if utf8.RuneCountInString(svcRef) > maxNameRunes {
		err := apperr.Validation("service 长度不能超过 100 个字符")
		s.mcpAuditFailure(ctx, c, "mcp.add_endpoint", "endpoint", "", summary, start, err)
		return nil, "", false, err
	}
	norm, err := validateEndpointInput(EndpointInput{
		Name:       in.Name,
		Method:     in.Method,
		URL:        in.URL,
		ParamsDesc: in.ParamsDesc,
		Notes:      in.Notes,
	})
	if err != nil {
		s.mcpAuditFailure(ctx, c, "mcp.add_endpoint", "endpoint", "", summary, start, err)
		return nil, "", false, err
	}
	nowStr := s.nowStr()
	var ep *model.Endpoint
	serviceName := ""
	created := false
	err = s.st.InTx(ctx, func(tx *sql.Tx) error {
		srow, err := s.resolveServiceRef(ctx, tx, svcRef)
		if err != nil {
			return err
		}
		if srow == nil {
			return apperr.NotFound("未找到服务")
		}
		serviceName = srow.Name

		existing, err := s.st.GetEndpointByKey(ctx, tx, srow.ID, norm.Method, norm.URL)
		if err != nil {
			return err
		}
		if existing != nil {
			if err := s.insertMcpAudit(ctx, tx, c, "mcp.add_endpoint", "endpoint", idStr(existing.ID), summary, start); err != nil {
				return err
			}
			ep = existing
			created = false
			return nil
		}
		e := &model.Endpoint{
			ServiceID:  srow.ID,
			Name:       norm.Name,
			Method:     norm.Method,
			URL:        norm.URL,
			ParamsDesc: norm.ParamsDesc,
			Notes:      norm.Notes,
			CreatedAt:  nowStr,
			UpdatedAt:  nowStr,
		}
		id, err := s.st.InsertEndpoint(ctx, tx, e)
		if err != nil {
			if store.IsUniqueViolation(err) {
				existing, gerr := s.st.GetEndpointByKey(ctx, tx, srow.ID, norm.Method, norm.URL)
				if gerr != nil {
					return gerr
				}
				if existing == nil {
					return err
				}
				if aerr := s.insertMcpAudit(ctx, tx, c, "mcp.add_endpoint", "endpoint", idStr(existing.ID), summary, start); aerr != nil {
					return aerr
				}
				ep = existing
				created = false
				return nil
			}
			if store.IsForeignKeyViolation(err) {
				return apperr.NotFound("未找到服务")
			}
			return err
		}
		e.ID = id
		if err := s.insertMcpAudit(ctx, tx, c, "mcp.add_endpoint", "endpoint", idStr(id), summary, start); err != nil {
			return err
		}
		ep = e
		created = true
		return nil
	})
	if err != nil {
		ae := toAppErr(err)
		s.mcpAuditFailure(ctx, c, "mcp.add_endpoint", "endpoint", "", summary, start, ae)
		return nil, serviceName, false, ae
	}
	return ep, serviceName, created, nil
}

// McpAddCredential 新增凭据（只增不改不删）：
//   - 授权闸门：调用方 Token 必须开启 allow_cred_write，否则返回 Forbidden；
//   - 服务必须已存在（按服务名或数字 id 解析），不自动创建服务；
//   - 凭据明文值立即加密落库（AES-256-GCM，第一值可为空），返回值只含脱敏值，绝不回显明文；
//   - 每次调用写审计 mcp.add_credential（摘要中 secret 与 secret2 恒为 ***）；
//   - 名称重复语义与 CreateCredential 一致：库内无 (service_id, name) 唯一约束，允许同名多条凭据。
func (s *Service) McpAddCredential(ctx context.Context, c model.Caller, in McpAddCredentialInput) (*model.Credential, error) {
	start := time.Now()
	summary := audit.Summarize(map[string]any{
		"service":    in.Service,
		"name":       in.Name,
		"type":       in.Type,
		"secret":     in.Secret,
		"secret2":    in.Secret2,
		"notes":      in.Notes,
		"expires_at": in.ExpiresAt,
	})
	if !c.AllowCredWrite {
		err := apperr.Forbidden(CredWriteForbiddenMsg)
		s.mcpAuditFailure(ctx, c, "mcp.add_credential", "credential", "", summary, start, err)
		return nil, err
	}
	norm, err := validateCredentialInput(CredentialInput{
		Type:      in.Type,
		Name:      in.Name,
		Secret:    in.Secret,
		Secret2:   in.Secret2,
		ExpiresAt: in.ExpiresAt,
		Notes:     in.Notes,
	}, true)
	if err != nil {
		s.mcpAuditFailure(ctx, c, "mcp.add_credential", "credential", "", summary, start, err)
		return nil, err
	}
	now := s.nowSec()
	if !expiresAfter(norm.ExpiresAt, now) {
		err := apperr.Validation("到期时间必须晚于当前时间")
		s.mcpAuditFailure(ctx, c, "mcp.add_credential", "credential", "", summary, start, err)
		return nil, err
	}
	svcRef := strings.TrimSpace(in.Service)
	if svcRef == "" {
		err := apperr.Validation("service 不能为空")
		s.mcpAuditFailure(ctx, c, "mcp.add_credential", "credential", "", summary, start, err)
		return nil, err
	}
	if utf8.RuneCountInString(svcRef) > maxNameRunes {
		err := apperr.Validation("service 长度不能超过 100 个字符")
		s.mcpAuditFailure(ctx, c, "mcp.add_credential", "credential", "", summary, start, err)
		return nil, err
	}
	nowStr := formatTS(now)
	var created *model.Credential
	err = s.st.InTx(ctx, func(tx *sql.Tx) error {
		srow, err := s.resolveServiceRef(ctx, tx, svcRef)
		if err != nil {
			return err
		}
		if srow == nil {
			return apperr.NotFound("未找到服务")
		}
		v1ct, v1nonce, v2ct, v2nonce, err := s.encryptCredentialValues(srow.ID, 0, norm.Secret, norm.Secret2)
		if err != nil {
			return err
		}
		row := &store.CredentialRow{
			ServiceID:        srow.ID,
			Type:             norm.Type,
			Name:             norm.Name,
			Value1Ciphertext: v1ct,
			Value1Nonce:      v1nonce,
			Value2Ciphertext: v2ct,
			Value2Nonce:      v2nonce,
			KeyVersion:       credentialKeyVersion,
			ExpiresAt:        norm.ExpiresAt,
			Notes:            norm.Notes,
			CreatedAt:        nowStr,
			UpdatedAt:        nowStr,
		}
		id, err := s.st.InsertCredential(ctx, tx, row)
		if err != nil {
			if store.IsForeignKeyViolation(err) {
				return apperr.NotFound("未找到服务")
			}
			return err
		}
		if err := s.insertMcpAudit(ctx, tx, c, "mcp.add_credential", "credential", idStr(id), summary, start); err != nil {
			return err
		}
		warnDays, err := s.expiryWarnDaysQ(ctx, tx)
		if err != nil {
			return err
		}
		created = &model.Credential{
			ID:        id,
			ServiceID: srow.ID,
			Type:      norm.Type,
			Name:      norm.Name,
			ExpiresAt: norm.ExpiresAt,
			Expiring:  isExpiring(norm.ExpiresAt, s.expiryThreshold(warnDays)),
			Notes:     norm.Notes,
			Masked:    maskCredentialValue(norm.Secret),
			Masked2:   maskCredentialValue(norm.Secret2),
			CreatedAt: nowStr,
			UpdatedAt: nowStr,
		}
		return nil
	})
	if err != nil {
		ae := toAppErr(err)
		s.mcpAuditFailure(ctx, c, "mcp.add_credential", "credential", "", summary, start, ae)
		return nil, ae
	}
	return created, nil
}

// McpListTags 返回标签及服务数量（数量降序、同数量按字母序）；每次调用写审计 mcp.list_tags。
func (s *Service) McpListTags(ctx context.Context, c model.Caller) ([]model.TagCount, error) {
	start := time.Now()
	summary := "{}"
	var tags []model.TagCount
	err := s.st.InTx(ctx, func(tx *sql.Tx) error {
		list, err := s.st.ListTagCounts(ctx, tx)
		if err != nil {
			return err
		}
		tags = list
		return s.insertMcpAudit(ctx, tx, c, "mcp.list_tags", "", "", summary, start)
	})
	if err != nil {
		ae := toAppErr(err)
		s.mcpAuditFailure(ctx, c, "mcp.list_tags", "", "", summary, start, ae)
		return nil, ae
	}
	if tags == nil {
		tags = []model.TagCount{}
	}
	return tags, nil
}

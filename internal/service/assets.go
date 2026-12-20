package service

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"apivault/internal/apperr"
	"apivault/internal/crypto"
	"apivault/internal/model"
	"apivault/internal/store"
)

// ---------- 模型转换辅助 ----------

func ptrStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func formatTags(tags []string) string {
	return "[" + strings.Join(tags, ",") + "]"
}

func serviceRowToModel(r *store.ServiceRow, tags []string) *model.Service {
	if tags == nil {
		tags = []string{}
	}
	return &model.Service{
		ID:         r.ID,
		Name:       r.Name,
		Website:    r.Website,
		ConsoleURL: r.ConsoleURL,
		DocsURL:    r.DocsURL,
		Notes:      r.Notes,
		Tags:       tags,
		CreatedAt:  r.CreatedAt,
		UpdatedAt:  r.UpdatedAt,
	}
}

func serviceListRowToModel(r store.ServiceListRow, tags []string) model.Service {
	if tags == nil {
		tags = []string{}
	}
	return model.Service{
		ID:              r.ID,
		Name:            r.Name,
		Website:         r.Website,
		ConsoleURL:      r.ConsoleURL,
		DocsURL:         r.DocsURL,
		Notes:           r.Notes,
		Tags:            tags,
		CreatedAt:       r.CreatedAt,
		UpdatedAt:       r.UpdatedAt,
		EndpointCount:   r.EndpointCount,
		CredentialCount: r.CredentialCount,
		Expiring:        r.Expiring,
	}
}

// credentialToModel 将凭据行转为对外模型：默认脱敏（解密失败时 Masked="****" 不报错）；
// reveal=true 且解密成功时填充 Value 明文。第二个返回值表示是否解密成功。
func (s *Service) credentialToModel(r store.CredentialRow, threshold string, reveal bool) (model.Credential, bool) {
	mc := model.Credential{
		ID:        r.ID,
		ServiceID: r.ServiceID,
		Type:      r.Type,
		Name:      r.Name,
		ExpiresAt: r.ExpiresAt,
		Expiring:  isExpiring(r.ExpiresAt, threshold),
		Notes:     r.Notes,
		CreatedAt: r.CreatedAt,
		UpdatedAt: r.UpdatedAt,
	}
	plain, err := s.cipher.Decrypt(r.ServiceID, r.ID, r.KeyVersion, r.Ciphertext, r.Nonce)
	if err != nil {
		mc.Masked = "****"
		return mc, false
	}
	mc.Masked = crypto.MaskSecret(plain)
	if reveal {
		mc.Value = plain
		return mc, true
	}
	return mc, false
}

// buildServiceDetail 组装服务详情（标签、端点、凭据脱敏）。
// 第二个返回值表示 reveal=true 时是否存在可解密凭据（即明文已暴露）。
func (s *Service) buildServiceDetail(ctx context.Context, q store.DBTX, row *store.ServiceRow, warnDays int, reveal bool) (*model.Service, bool, error) {
	tags, err := s.st.ListServiceTags(ctx, q, row.ID)
	if err != nil {
		return nil, false, err
	}
	if tags == nil {
		tags = []string{}
	}
	eps, err := s.st.ListEndpointsByService(ctx, q, row.ID)
	if err != nil {
		return nil, false, err
	}
	if eps == nil {
		eps = []model.Endpoint{}
	}
	creds, err := s.st.ListCredentialsByService(ctx, q, row.ID)
	if err != nil {
		return nil, false, err
	}
	threshold := s.expiryThreshold(warnDays)
	out := serviceRowToModel(row, tags)
	out.Endpoints = eps
	out.Credentials = make([]model.Credential, 0, len(creds))
	out.EndpointCount = len(eps)
	out.CredentialCount = len(creds)
	anyPlain := false
	for _, cr := range creds {
		mc, decrypted := s.credentialToModel(cr, threshold, reveal)
		if decrypted && reveal {
			anyPlain = true
		}
		if mc.Expiring {
			out.Expiring = true
		}
		out.Credentials = append(out.Credentials, mc)
	}
	return out, anyPlain, nil
}

// ---------- 服务（Service 资产） ----------

// ListServices 分页查询服务列表；q 匹配名称/官网/文档/备注/标签/端点名/端点URL；tag 精确匹配标签。
func (s *Service) ListServices(ctx context.Context, c model.Caller, q, tag string, page, pageSize int) ([]model.Service, int, error) {
	page, pageSize, err := normalizePagination(page, pageSize)
	if err != nil {
		return nil, 0, err
	}
	rdb := s.st.Read()
	warnDays, err := s.expiryWarnDaysQ(ctx, rdb)
	if err != nil {
		return nil, 0, apperr.Internal("服务器内部错误")
	}
	rows, total, err := s.st.ListServices(ctx, rdb, store.ServiceFilter{
		Query:          strings.TrimSpace(q),
		Tag:            strings.TrimSpace(tag),
		ExpiringBefore: s.expiryThreshold(warnDays),
		Limit:          pageSize,
		Offset:         (page - 1) * pageSize,
	})
	if err != nil {
		return nil, 0, apperr.Internal("服务器内部错误")
	}
	ids := make([]int64, 0, len(rows))
	for _, r := range rows {
		ids = append(ids, r.ID)
	}
	tags, err := s.st.TagsForServices(ctx, rdb, ids)
	if err != nil {
		return nil, 0, apperr.Internal("服务器内部错误")
	}
	items := make([]model.Service, 0, len(rows))
	for _, r := range rows {
		items = append(items, serviceListRowToModel(r, tags[r.ID]))
	}
	return items, total, nil
}

// GetService 返回服务详情（含端点、凭据脱敏、计数与到期标记）。
func (s *Service) GetService(ctx context.Context, c model.Caller, id int64) (*model.Service, error) {
	if id <= 0 {
		return nil, apperr.NotFound("资源不存在")
	}
	rdb := s.st.Read()
	row, err := s.st.GetServiceByID(ctx, rdb, id)
	if err != nil {
		return nil, apperr.Internal("服务器内部错误")
	}
	if row == nil {
		return nil, apperr.NotFound("资源不存在")
	}
	warnDays, err := s.expiryWarnDaysQ(ctx, rdb)
	if err != nil {
		return nil, apperr.Internal("服务器内部错误")
	}
	detail, _, err := s.buildServiceDetail(ctx, rdb, row, warnDays, false)
	if err != nil {
		return nil, apperr.Internal("服务器内部错误")
	}
	return detail, nil
}

// CreateService 新建服务（名称唯一，冲突 409）。
func (s *Service) CreateService(ctx context.Context, c model.Caller, in ServiceInput) (*model.Service, error) {
	start := time.Now()
	norm, err := validateServiceInput(in)
	if err != nil {
		s.auditFailure(ctx, c, "service.create", "service", "", fmt.Sprintf("name=%q", strings.TrimSpace(in.Name)), start, err)
		return nil, err
	}
	summary := fmt.Sprintf("name=%q tags=%s", norm.Name, formatTags(norm.Tags))
	nowStr := s.nowStr()
	key := nameKey(norm.Name)
	var created *model.Service
	err = s.st.InTx(ctx, func(tx *sql.Tx) error {
		existing, err := s.st.GetServiceByNameKey(ctx, tx, key)
		if err != nil {
			return err
		}
		if existing != nil {
			return apperr.Conflict("服务名称已存在")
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
				return apperr.Conflict("服务名称已存在")
			}
			return err
		}
		if err := s.st.ReplaceServiceTags(ctx, tx, id, norm.Tags); err != nil {
			return err
		}
		if err := s.insertAdminAudit(ctx, tx, c, "service.create", "service", idStr(id), summary, start); err != nil {
			return err
		}
		created = serviceRowToModel(row, norm.Tags)
		return nil
	})
	if err != nil {
		ae := toAppErr(err)
		s.auditFailure(ctx, c, "service.create", "service", "", summary, start, ae)
		return nil, ae
	}
	return created, nil
}

// UpdateService 更新服务字段并整体替换标签集合；返回最新详情。
func (s *Service) UpdateService(ctx context.Context, c model.Caller, id int64, in ServiceInput) (*model.Service, error) {
	start := time.Now()
	preSummary := fmt.Sprintf("service_id=%d", id)
	if id <= 0 {
		err := apperr.NotFound("资源不存在")
		s.auditFailure(ctx, c, "service.update", "service", idStr(id), preSummary, start, err)
		return nil, err
	}
	norm, err := validateServiceInput(in)
	if err != nil {
		s.auditFailure(ctx, c, "service.update", "service", idStr(id), preSummary, start, err)
		return nil, err
	}
	summary := fmt.Sprintf("service_id=%d name=%q tags=%s", id, norm.Name, formatTags(norm.Tags))
	nowStr := s.nowStr()
	key := nameKey(norm.Name)
	var updated *model.Service
	err = s.st.InTx(ctx, func(tx *sql.Tx) error {
		row, err := s.st.GetServiceByID(ctx, tx, id)
		if err != nil {
			return err
		}
		if row == nil {
			return apperr.NotFound("资源不存在")
		}
		if row.NameKey != key {
			other, err := s.st.GetServiceByNameKey(ctx, tx, key)
			if err != nil {
				return err
			}
			if other != nil && other.ID != id {
				return apperr.Conflict("服务名称已存在")
			}
		}
		row.Name = norm.Name
		row.NameKey = key
		row.Website = norm.Website
		row.ConsoleURL = norm.ConsoleURL
		row.DocsURL = norm.DocsURL
		row.Notes = norm.Notes
		row.UpdatedAt = nowStr
		if err := s.st.UpdateService(ctx, tx, row); err != nil {
			if store.IsUniqueViolation(err) {
				return apperr.Conflict("服务名称已存在")
			}
			return err
		}
		if err := s.st.ReplaceServiceTags(ctx, tx, id, norm.Tags); err != nil {
			return err
		}
		warnDays, err := s.expiryWarnDaysQ(ctx, tx)
		if err != nil {
			return err
		}
		detail, _, err := s.buildServiceDetail(ctx, tx, row, warnDays, false)
		if err != nil {
			return err
		}
		if err := s.insertAdminAudit(ctx, tx, c, "service.update", "service", idStr(id), summary, start); err != nil {
			return err
		}
		updated = detail
		return nil
	})
	if err != nil {
		ae := toAppErr(err)
		s.auditFailure(ctx, c, "service.update", "service", idStr(id), preSummary, start, ae)
		return nil, ae
	}
	return updated, nil
}

// DeleteService 删除服务（外键级联端点、标签、凭据），返回受影响数量。
func (s *Service) DeleteService(ctx context.Context, c model.Caller, id int64) (DeleteResult, error) {
	start := time.Now()
	preSummary := fmt.Sprintf("service_id=%d", id)
	if id <= 0 {
		err := apperr.NotFound("资源不存在")
		s.auditFailure(ctx, c, "service.delete", "service", idStr(id), preSummary, start, err)
		return DeleteResult{}, err
	}
	var res DeleteResult
	err := s.st.InTx(ctx, func(tx *sql.Tx) error {
		row, err := s.st.GetServiceByID(ctx, tx, id)
		if err != nil {
			return err
		}
		if row == nil {
			return apperr.NotFound("资源不存在")
		}
		eps, err := s.st.CountEndpointsByService(ctx, tx, id)
		if err != nil {
			return err
		}
		creds, err := s.st.CountCredentialsByService(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := s.st.DeleteService(ctx, tx, id); err != nil {
			return err
		}
		summary := fmt.Sprintf("service_id=%d name=%q endpoints=%d credentials=%d", id, row.Name, eps, creds)
		if err := s.insertAdminAudit(ctx, tx, c, "service.delete", "service", idStr(id), summary, start); err != nil {
			return err
		}
		res = DeleteResult{Endpoints: eps, Credentials: creds}
		return nil
	})
	if err != nil {
		ae := toAppErr(err)
		s.auditFailure(ctx, c, "service.delete", "service", idStr(id), preSummary, start, ae)
		return DeleteResult{}, ae
	}
	return res, nil
}

// ---------- 端点 ----------

// CreateEndpoint 为指定服务新增端点；serviceID 不存在返回 404；(service_id, method, url) 冲突返回 409。
func (s *Service) CreateEndpoint(ctx context.Context, c model.Caller, serviceID int64, in EndpointInput) (*model.Endpoint, error) {
	start := time.Now()
	preSummary := fmt.Sprintf("service_id=%d name=%q method=%q url=%q", serviceID, strings.TrimSpace(in.Name), strings.ToUpper(strings.TrimSpace(in.Method)), strings.TrimSpace(in.URL))
	norm, err := validateEndpointInput(in)
	if err != nil {
		s.auditFailure(ctx, c, "endpoint.create", "endpoint", "", preSummary, start, err)
		return nil, err
	}
	summary := fmt.Sprintf("service_id=%d name=%q method=%s url=%q", serviceID, norm.Name, norm.Method, norm.URL)
	nowStr := s.nowStr()
	var created *model.Endpoint
	err = s.st.InTx(ctx, func(tx *sql.Tx) error {
		svc, err := s.st.GetServiceByID(ctx, tx, serviceID)
		if err != nil {
			return err
		}
		if svc == nil {
			return apperr.NotFound("资源不存在")
		}
		existing, err := s.st.GetEndpointByKey(ctx, tx, serviceID, norm.Method, norm.URL)
		if err != nil {
			return err
		}
		if existing != nil {
			return apperr.Conflict("端点已存在")
		}
		e := &model.Endpoint{
			ServiceID:  serviceID,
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
				return apperr.Conflict("端点已存在")
			}
			if store.IsForeignKeyViolation(err) {
				return apperr.NotFound("资源不存在")
			}
			return err
		}
		if err := s.insertAdminAudit(ctx, tx, c, "endpoint.create", "endpoint", idStr(id), summary, start); err != nil {
			return err
		}
		created = e
		return nil
	})
	if err != nil {
		ae := toAppErr(err)
		s.auditFailure(ctx, c, "endpoint.create", "endpoint", "", preSummary, start, ae)
		return nil, ae
	}
	return created, nil
}

// UpdateEndpoint 更新端点；不存在 404；唯一键冲突 409。
func (s *Service) UpdateEndpoint(ctx context.Context, c model.Caller, id int64, in EndpointInput) (*model.Endpoint, error) {
	start := time.Now()
	preSummary := fmt.Sprintf("endpoint_id=%d", id)
	if id <= 0 {
		err := apperr.NotFound("资源不存在")
		s.auditFailure(ctx, c, "endpoint.update", "endpoint", idStr(id), preSummary, start, err)
		return nil, err
	}
	norm, err := validateEndpointInput(in)
	if err != nil {
		s.auditFailure(ctx, c, "endpoint.update", "endpoint", idStr(id), preSummary, start, err)
		return nil, err
	}
	summary := fmt.Sprintf("endpoint_id=%d name=%q method=%s url=%q", id, norm.Name, norm.Method, norm.URL)
	var updated *model.Endpoint
	err = s.st.InTx(ctx, func(tx *sql.Tx) error {
		e, err := s.st.GetEndpointByID(ctx, tx, id)
		if err != nil {
			return err
		}
		if e == nil {
			return apperr.NotFound("资源不存在")
		}
		if e.Method != norm.Method || e.URL != norm.URL {
			other, err := s.st.GetEndpointByKey(ctx, tx, e.ServiceID, norm.Method, norm.URL)
			if err != nil {
				return err
			}
			if other != nil && other.ID != id {
				return apperr.Conflict("端点已存在")
			}
		}
		e.Name = norm.Name
		e.Method = norm.Method
		e.URL = norm.URL
		e.ParamsDesc = norm.ParamsDesc
		e.Notes = norm.Notes
		e.UpdatedAt = s.nowStr()
		if err := s.st.UpdateEndpoint(ctx, tx, e); err != nil {
			if store.IsUniqueViolation(err) {
				return apperr.Conflict("端点已存在")
			}
			return err
		}
		if err := s.insertAdminAudit(ctx, tx, c, "endpoint.update", "endpoint", idStr(id), summary, start); err != nil {
			return err
		}
		updated = e
		return nil
	})
	if err != nil {
		ae := toAppErr(err)
		s.auditFailure(ctx, c, "endpoint.update", "endpoint", idStr(id), preSummary, start, ae)
		return nil, ae
	}
	return updated, nil
}

// DeleteEndpoint 删除端点；不存在 404。
func (s *Service) DeleteEndpoint(ctx context.Context, c model.Caller, id int64) error {
	start := time.Now()
	preSummary := fmt.Sprintf("endpoint_id=%d", id)
	if id <= 0 {
		err := apperr.NotFound("资源不存在")
		s.auditFailure(ctx, c, "endpoint.delete", "endpoint", idStr(id), preSummary, start, err)
		return err
	}
	err := s.st.InTx(ctx, func(tx *sql.Tx) error {
		e, err := s.st.GetEndpointByID(ctx, tx, id)
		if err != nil {
			return err
		}
		if e == nil {
			return apperr.NotFound("资源不存在")
		}
		if err := s.st.DeleteEndpoint(ctx, tx, id); err != nil {
			return err
		}
		summary := fmt.Sprintf("endpoint_id=%d service_id=%d name=%q method=%s url=%q", id, e.ServiceID, e.Name, e.Method, e.URL)
		return s.insertAdminAudit(ctx, tx, c, "endpoint.delete", "endpoint", idStr(id), summary, start)
	})
	if err != nil {
		ae := toAppErr(err)
		s.auditFailure(ctx, c, "endpoint.delete", "endpoint", idStr(id), preSummary, start, ae)
		return ae
	}
	return nil
}

// ---------- 凭据 ----------

// CreateCredential 新增凭据：明文立即加密落库，响应仅含脱敏值；审计摘要中 secret 恒为 ***。
func (s *Service) CreateCredential(ctx context.Context, c model.Caller, serviceID int64, in CredentialInput) (*model.Credential, error) {
	start := time.Now()
	preSummary := fmt.Sprintf("service_id=%d type=%q name=%q secret=***", serviceID, strings.TrimSpace(in.Type), strings.TrimSpace(in.Name))
	now := s.nowSec()
	norm, err := validateCredentialInput(in, true)
	if err != nil {
		s.auditFailure(ctx, c, "credential.create", "credential", "", preSummary, start, err)
		return nil, err
	}
	if !expiresAfter(norm.ExpiresAt, now) {
		err := apperr.Validation("到期时间必须晚于当前时间")
		s.auditFailure(ctx, c, "credential.create", "credential", "", preSummary, start, err)
		return nil, err
	}
	summary := fmt.Sprintf("service_id=%d type=%s name=%q expires_at=%q secret=***", serviceID, norm.Type, norm.Name, ptrStr(norm.ExpiresAt))
	const keyVersion = 1
	ciphertext, nonce, err := s.cipher.Encrypt(serviceID, 0, keyVersion, norm.Secret)
	if err != nil {
		ae := apperr.Internal("服务器内部错误")
		s.auditFailure(ctx, c, "credential.create", "credential", "", preSummary, start, ae)
		return nil, ae
	}
	nowStr := formatTS(now)
	var created *model.Credential
	err = s.st.InTx(ctx, func(tx *sql.Tx) error {
		svc, err := s.st.GetServiceByID(ctx, tx, serviceID)
		if err != nil {
			return err
		}
		if svc == nil {
			return apperr.NotFound("资源不存在")
		}
		row := &store.CredentialRow{
			ServiceID:  serviceID,
			Type:       norm.Type,
			Name:       norm.Name,
			Ciphertext: ciphertext,
			Nonce:      nonce,
			KeyVersion: keyVersion,
			ExpiresAt:  norm.ExpiresAt,
			Notes:      norm.Notes,
			CreatedAt:  nowStr,
			UpdatedAt:  nowStr,
		}
		id, err := s.st.InsertCredential(ctx, tx, row)
		if err != nil {
			if store.IsForeignKeyViolation(err) {
				return apperr.NotFound("资源不存在")
			}
			return err
		}
		row.ID = id
		if err := s.insertAdminAudit(ctx, tx, c, "credential.create", "credential", idStr(id), summary, start); err != nil {
			return err
		}
		warnDays, err := s.expiryWarnDaysQ(ctx, tx)
		if err != nil {
			return err
		}
		mc, _ := s.credentialToModel(*row, s.expiryThreshold(warnDays), false)
		mc.Masked = crypto.MaskSecret(norm.Secret)
		created = &mc
		return nil
	})
	if err != nil {
		ae := toAppErr(err)
		s.auditFailure(ctx, c, "credential.create", "credential", "", preSummary, start, ae)
		return nil, ae
	}
	return created, nil
}

// UpdateCredential 更新凭据；secret 为空时保留原密文。
func (s *Service) UpdateCredential(ctx context.Context, c model.Caller, id int64, in CredentialInput) (*model.Credential, error) {
	start := time.Now()
	preSummary := fmt.Sprintf("credential_id=%d type=%q name=%q", id, strings.TrimSpace(in.Type), strings.TrimSpace(in.Name))
	if id <= 0 {
		err := apperr.NotFound("资源不存在")
		s.auditFailure(ctx, c, "credential.update", "credential", idStr(id), preSummary, start, err)
		return nil, err
	}
	now := s.nowSec()
	norm, err := validateCredentialInput(in, false)
	if err != nil {
		s.auditFailure(ctx, c, "credential.update", "credential", idStr(id), preSummary, start, err)
		return nil, err
	}
	secretChanged := len(norm.Secret) > 0
	secretPart := "secret_unchanged=true"
	if secretChanged {
		secretPart = "secret=***"
	}
	summary := fmt.Sprintf("credential_id=%d type=%s name=%q expires_at=%q %s", id, norm.Type, norm.Name, ptrStr(norm.ExpiresAt), secretPart)
	nowStr := formatTS(now)
	var updated *model.Credential
	err = s.st.InTx(ctx, func(tx *sql.Tx) error {
		row, err := s.st.GetCredentialByID(ctx, tx, id)
		if err != nil {
			return err
		}
		if row == nil {
			return apperr.NotFound("资源不存在")
		}
		// 到期时间须晚于当前时间；若沿用原值（未修改）则允许已过期的凭据继续编辑其他字段
		if !expiresAfter(norm.ExpiresAt, now) && (row.ExpiresAt == nil || *row.ExpiresAt != ptrStr(norm.ExpiresAt)) {
			return apperr.Validation("到期时间必须晚于当前时间")
		}
		if secretChanged {
			const keyVersion = 1
			ct, nonce, err := s.cipher.Encrypt(row.ServiceID, row.ID, keyVersion, norm.Secret)
			if err != nil {
				return err
			}
			row.Ciphertext = ct
			row.Nonce = nonce
			row.KeyVersion = keyVersion
		}
		row.Type = norm.Type
		row.Name = norm.Name
		row.ExpiresAt = norm.ExpiresAt
		row.Notes = norm.Notes
		row.UpdatedAt = nowStr
		if err := s.st.UpdateCredential(ctx, tx, row); err != nil {
			return err
		}
		if err := s.insertAdminAudit(ctx, tx, c, "credential.update", "credential", idStr(id), summary, start); err != nil {
			return err
		}
		warnDays, err := s.expiryWarnDaysQ(ctx, tx)
		if err != nil {
			return err
		}
		mc, _ := s.credentialToModel(*row, s.expiryThreshold(warnDays), false)
		if secretChanged {
			mc.Masked = crypto.MaskSecret(norm.Secret)
		}
		updated = &mc
		return nil
	})
	if err != nil {
		ae := toAppErr(err)
		s.auditFailure(ctx, c, "credential.update", "credential", idStr(id), preSummary, start, ae)
		return nil, ae
	}
	return updated, nil
}

// DeleteCredential 删除凭据；不存在 404。
func (s *Service) DeleteCredential(ctx context.Context, c model.Caller, id int64) error {
	start := time.Now()
	preSummary := fmt.Sprintf("credential_id=%d", id)
	if id <= 0 {
		err := apperr.NotFound("资源不存在")
		s.auditFailure(ctx, c, "credential.delete", "credential", idStr(id), preSummary, start, err)
		return err
	}
	err := s.st.InTx(ctx, func(tx *sql.Tx) error {
		row, err := s.st.GetCredentialByID(ctx, tx, id)
		if err != nil {
			return err
		}
		if row == nil {
			return apperr.NotFound("资源不存在")
		}
		if err := s.st.DeleteCredential(ctx, tx, id); err != nil {
			return err
		}
		summary := fmt.Sprintf("credential_id=%d service_id=%d type=%s name=%q", id, row.ServiceID, row.Type, row.Name)
		return s.insertAdminAudit(ctx, tx, c, "credential.delete", "credential", idStr(id), summary, start)
	})
	if err != nil {
		ae := toAppErr(err)
		s.auditFailure(ctx, c, "credential.delete", "credential", idStr(id), preSummary, start, ae)
		return ae
	}
	return nil
}

// RevealCredential 返回凭据明文并写审计 credential.reveal（摘要不含明文）。
// 解密失败返回 DECRYPTION_FAILED(500)。
func (s *Service) RevealCredential(ctx context.Context, c model.Caller, id int64) (string, error) {
	start := time.Now()
	okSummary := fmt.Sprintf("credential_id=%d plaintext_exposed=true", id)
	failSummary := fmt.Sprintf("credential_id=%d plaintext_exposed=false", id)
	if id <= 0 {
		err := apperr.NotFound("资源不存在")
		s.auditFailure(ctx, c, "credential.reveal", "credential", idStr(id), failSummary, start, err)
		return "", err
	}
	var plain string
	err := s.st.InTx(ctx, func(tx *sql.Tx) error {
		row, err := s.st.GetCredentialByID(ctx, tx, id)
		if err != nil {
			return err
		}
		if row == nil {
			return apperr.NotFound("资源不存在")
		}
		p, derr := s.cipher.Decrypt(row.ServiceID, row.ID, row.KeyVersion, row.Ciphertext, row.Nonce)
		if derr != nil {
			return apperr.New("DECRYPTION_FAILED", "凭据无法解密，主密钥可能不匹配", 500)
		}
		plain = p
		return s.insertAdminAudit(ctx, tx, c, "credential.reveal", "credential", idStr(id), okSummary, start)
	})
	if err != nil {
		ae := toAppErr(err)
		s.auditFailure(ctx, c, "credential.reveal", "credential", idStr(id), failSummary, start, ae)
		return "", ae
	}
	return plain, nil
}

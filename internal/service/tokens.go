package service

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"apivault/internal/apperr"
	"apivault/internal/crypto"
	"apivault/internal/model"
	"apivault/internal/store"
)

const tokenLastUsedThrottle = 10 * time.Second

// ListTokens 返回全部 MCP Token（不含哈希），按 id 降序。
func (s *Service) ListTokens(ctx context.Context, c model.Caller) ([]model.Token, error) {
	rows, err := s.st.ListTokens(ctx, s.st.Read())
	if err != nil {
		return nil, apperr.Internal("服务器内部错误")
	}
	out := make([]model.Token, 0, len(rows))
	for i := range rows {
		out = append(out, rows[i].ToModel())
	}
	return out, nil
}

// CreateToken 新建 MCP Token，明文仅此一次返回；库内只存前缀与 SHA-256 哈希。
func (s *Service) CreateToken(ctx context.Context, c model.Caller, name string) (*model.Token, string, error) {
	start := time.Now()
	rawName := strings.TrimSpace(name)
	normName, err := validateTokenName(name)
	if err != nil {
		s.auditFailure(ctx, c, "token.create", "token", "", fmt.Sprintf("name=%q", rawName), start, err)
		return nil, "", err
	}
	summary := fmt.Sprintf("name=%q", normName)
	nowStr := s.nowStr()
	var row *store.TokenRow
	var plaintext string
	err = s.st.InTx(ctx, func(tx *sql.Tx) error {
		for attempt := 0; attempt < 8; attempt++ {
			prefix, token, hash, gerr := crypto.GenerateToken()
			if gerr != nil {
				return gerr
			}
			existing, err := s.st.GetTokenByPrefix(ctx, tx, prefix)
			if err != nil {
				return err
			}
			if existing != nil {
				continue // 前缀碰撞，重新生成
			}
			r := &store.TokenRow{
				Name:        normName,
				TokenPrefix: prefix,
				TokenHash:   hash,
				CreatedAt:   nowStr,
			}
			id, err := s.st.InsertToken(ctx, tx, r)
			if err != nil {
				if store.IsUniqueViolation(err) {
					continue
				}
				return err
			}
			r.ID = id
			if err := s.insertAdminAudit(ctx, tx, c, "token.create", "token", idStr(id), summary, start); err != nil {
				return err
			}
			row = r
			plaintext = token
			return nil
		}
		return apperr.Internal("Token 生成冲突，请重试")
	})
	if err != nil {
		ae := toAppErr(err)
		s.auditFailure(ctx, c, "token.create", "token", "", summary, start, ae)
		return nil, "", ae
	}
	tk := row.ToModel()
	return &tk, plaintext, nil
}

// UpdateToken 重命名或切换凭据开关；已吊销 Token 返回 Conflict。
func (s *Service) UpdateToken(ctx context.Context, c model.Caller, id int64, in TokenUpdate) (*model.Token, error) {
	start := time.Now()
	preSummary := fmt.Sprintf("token_id=%d", id)
	if id <= 0 {
		err := apperr.NotFound("资源不存在")
		s.auditFailure(ctx, c, "token.update", "token", idStr(id), preSummary, start, err)
		return nil, err
	}
	hasName := in.Name != nil
	newName := ""
	if hasName {
		n, err := validateTokenName(*in.Name)
		if err != nil {
			s.auditFailure(ctx, c, "token.update", "token", idStr(id), preSummary, start, err)
			return nil, err
		}
		newName = n
	}
	var out model.Token
	err := s.st.InTx(ctx, func(tx *sql.Tx) error {
		row, err := s.st.GetTokenByID(ctx, tx, id)
		if err != nil {
			return err
		}
		if row == nil {
			return apperr.NotFound("资源不存在")
		}
		if row.RevokedAt != nil {
			return apperr.Conflict("Token 已吊销")
		}
		if hasName {
			row.Name = newName
		}
		if in.AllowCredRead != nil {
			row.AllowCredRead = *in.AllowCredRead
		}
		if in.AllowCredWrite != nil {
			row.AllowCredWrite = *in.AllowCredWrite
		}
		if err := s.st.UpdateToken(ctx, tx, id, row.Name, row.AllowCredRead, row.AllowCredWrite); err != nil {
			return err
		}
		summary := fmt.Sprintf("token_id=%d name=%q allow_cred_read=%t allow_cred_write=%t", id, row.Name, row.AllowCredRead, row.AllowCredWrite)
		if err := s.insertAdminAudit(ctx, tx, c, "token.update", "token", idStr(id), summary, start); err != nil {
			return err
		}
		out = row.ToModel()
		return nil
	})
	if err != nil {
		ae := toAppErr(err)
		s.auditFailure(ctx, c, "token.update", "token", idStr(id), preSummary, start, ae)
		return nil, ae
	}
	return &out, nil
}

// RevokeToken 软删除 Token（写 revoked_at）；重复吊销幂等。
func (s *Service) RevokeToken(ctx context.Context, c model.Caller, id int64) error {
	start := time.Now()
	preSummary := fmt.Sprintf("token_id=%d", id)
	if id <= 0 {
		err := apperr.NotFound("资源不存在")
		s.auditFailure(ctx, c, "token.revoke", "token", idStr(id), preSummary, start, err)
		return err
	}
	err := s.st.InTx(ctx, func(tx *sql.Tx) error {
		row, err := s.st.GetTokenByID(ctx, tx, id)
		if err != nil {
			return err
		}
		if row == nil {
			return apperr.NotFound("资源不存在")
		}
		changed := false
		if row.RevokedAt == nil {
			changed, err = s.st.RevokeToken(ctx, tx, id, s.nowStr())
			if err != nil {
				return err
			}
		}
		summary := fmt.Sprintf("token_id=%d name=%q already_revoked=%t", id, row.Name, !changed)
		return s.insertAdminAudit(ctx, tx, c, "token.revoke", "token", idStr(id), summary, start)
	})
	if err != nil {
		ae := toAppErr(err)
		s.auditFailure(ctx, c, "token.revoke", "token", idStr(id), preSummary, start, ae)
		return ae
	}
	return nil
}

// VerifyMcpToken 校验 MCP Token 明文：按前缀定位后常量时间比较哈希，并检查是否吊销。
// 无效/吊销返回 Unauthorized(401)；last_used_at 按 >=10s 间隔节流更新。
func (s *Service) VerifyMcpToken(ctx context.Context, plaintext string) (*model.Token, error) {
	if len(plaintext) < crypto.TokenPrefixLen {
		return nil, apperr.Unauthorized("Token 无效")
	}
	prefix := plaintext[:crypto.TokenPrefixLen]
	row, err := s.st.GetTokenByPrefix(ctx, s.st.Read(), prefix)
	if err != nil {
		return nil, apperr.Internal("服务器内部错误")
	}
	if row == nil {
		return nil, apperr.Unauthorized("Token 无效")
	}
	hash := crypto.HashToken(plaintext)
	if subtle.ConstantTimeCompare(hash, row.TokenHash) != 1 {
		return nil, apperr.Unauthorized("Token 无效")
	}
	if row.RevokedAt != nil {
		return nil, apperr.Unauthorized("Token 已吊销")
	}
	now := s.nowSec()
	nowStr := formatTS(now)
	cutoff := formatTS(now.Add(-tokenLastUsedThrottle))
	updated, uerr := s.st.TouchTokenLastUsed(ctx, s.st.Write(), row.ID, nowStr, cutoff)
	if uerr == nil && updated {
		v := nowStr
		row.LastUsedAt = &v
	}
	tk := row.ToModel()
	return &tk, nil
}

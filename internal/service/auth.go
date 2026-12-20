package service

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"apivault/internal/apperr"
	"apivault/internal/crypto"
	"apivault/internal/model"
	"apivault/internal/store"
)

const (
	sessionAbsoluteTTL = 12 * time.Hour
	sessionIdleTTL     = 2 * time.Hour
	// sessionRefreshThrottle 会话滑动刷新的最小写间隔：距上次刷新不足该时长时只读不写，
	// 避免每个已认证请求都占用唯一的写连接（需求 §6.1「限频写」）。
	sessionRefreshThrottle = 60 * time.Second
	loginWindow            = 15 * time.Minute
	maxLoginFailures       = 5
	loginMapSoftLimit      = 1024
)

// 认证事件审计动作名。
const (
	auditActionAuthSetup          = "auth.setup"
	auditActionAuthLogin          = "auth.login"
	auditActionAuthLogout         = "auth.logout"
	auditActionAuthPasswordChange = "auth.password_change"
)

type loginFailure struct {
	failures    int
	windowStart time.Time
}

// IsSetupComplete 返回系统是否已完成初始化。
func (s *Service) IsSetupComplete(ctx context.Context) (bool, error) {
	v, ok, err := s.st.GetSetting(ctx, s.st.Read(), settingSetupCompleted)
	if err != nil {
		return false, apperr.Internal("服务器内部错误")
	}
	return ok && v == "true", nil
}

// constantTimeTokenEqual 常量时间比较两个初始化令牌（先做 SHA-256 统一长度）。
func constantTimeTokenEqual(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

// ---------- 认证事件审计 ----------

// authAuditSummary 生成认证事件审计摘要：只记 IP 与结果，
// 绝不包含密码、密码长度或任何可用于推断密码的派生特征。
func authAuditSummary(ip, result string) string {
	return fmt.Sprintf("ip=%s result=%s", ip, result)
}

// writeAuthAudit 独立写入认证事件审计：写入失败不得影响登录/登出/改密的结果。
// 不随业务事务回滚，且不受请求取消影响。
func (s *Service) writeAuthAudit(ctx context.Context, c model.Caller, action, ip, result string, start time.Time) {
	if ctx == nil {
		ctx = context.Background()
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	l := s.buildAuditLog("admin", c, action, "", "", authAuditSummary(ip, result), result, start, nil)
	if _, err := s.st.InsertAudit(actx, s.st.Write(), l); err != nil {
		slog.Warn("写入认证事件审计失败", "action", action, "error", err)
	}
}

// Setup 首次初始化管理员密码。
// 已完成 → Gone(410)；令牌错误或未启用 → Forbidden(403)；密码策略不满足 → Validation(400)。
// 成功后写认证事件审计 auth.setup（失败不写，避免未鉴权端点被用于放大审计写入）。
func (s *Service) Setup(ctx context.Context, setupToken, password string, c model.Caller) error {
	start := time.Now()
	s.setupMu.Lock()
	defer s.setupMu.Unlock()

	complete, err := s.IsSetupComplete(ctx)
	if err != nil {
		return err
	}
	if complete {
		return apperr.Gone("系统已完成初始化")
	}
	if s.setupToken == "" {
		return apperr.Forbidden("未启用初始化令牌")
	}
	if !constantTimeTokenEqual(setupToken, s.setupToken) {
		return apperr.Forbidden("初始化令牌无效")
	}
	if err := validatePassword(password); err != nil {
		return err
	}
	hash, err := crypto.HashPassword(password)
	if err != nil {
		return apperr.Internal("服务器内部错误")
	}
	nowStr := s.nowStr()
	err = s.st.InTx(ctx, func(tx *sql.Tx) error {
		v, ok, err := s.st.GetSetting(ctx, tx, settingSetupCompleted)
		if err != nil {
			return err
		}
		if ok && v == "true" {
			return apperr.Gone("系统已完成初始化")
		}
		if err := s.st.SetSetting(ctx, tx, settingAdminPasswordHash, hash, nowStr); err != nil {
			return err
		}
		if err := s.st.SetSetting(ctx, tx, settingAdminPasswordUpdatedAt, nowStr, nowStr); err != nil {
			return err
		}
		return s.st.SetSetting(ctx, tx, settingSetupCompleted, "true", nowStr)
	})
	if err != nil {
		return toAppErr(err)
	}
	// 一次性令牌使用后失效
	s.setupToken = ""
	s.writeAuthAudit(ctx, c, auditActionAuthSetup, c.IP, "ok", start)
	return nil
}

// ---------- 登录限速（内存，按 IP） ----------

func (s *Service) isLoginLocked(ip string, now time.Time) bool {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	st, ok := s.loginFailures[ip]
	if !ok {
		return false
	}
	if now.Sub(st.windowStart) >= loginWindow {
		delete(s.loginFailures, ip)
		return false
	}
	return st.failures >= maxLoginFailures
}

func (s *Service) recordLoginFailure(ip string, now time.Time) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	st, ok := s.loginFailures[ip]
	if !ok || now.Sub(st.windowStart) >= loginWindow {
		st = &loginFailure{windowStart: now}
		s.loginFailures[ip] = st
	}
	st.failures++
	if len(s.loginFailures) > loginMapSoftLimit {
		for k, v := range s.loginFailures {
			if now.Sub(v.windowStart) >= loginWindow {
				delete(s.loginFailures, k)
			}
		}
	}
}

func (s *Service) clearLoginFailures(ip string) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	delete(s.loginFailures, ip)
}

// Login 校验管理员密码并创建会话。
// 同一 IP 15 分钟内失败 5 次后，窗口内后续登录（即使密码正确）返回 429。
//
// 审计：密码校验失败与成功均写 auth.login（status=error / ok）；
// 被限速（429）的请求不写审计，否则未鉴权端点会被用于放大审计写入。
func (s *Service) Login(ctx context.Context, password string, c model.Caller) (sessionToken string, expiresAt string, err error) {
	start := time.Now()
	now := s.nowSec()
	ip := c.IP
	if s.isLoginLocked(ip, now) {
		return "", "", apperr.RateLimited("登录失败次数过多，请稍后再试")
	}
	hash, ok, err := s.st.GetSetting(ctx, s.st.Read(), settingAdminPasswordHash)
	if err != nil {
		return "", "", apperr.Internal("服务器内部错误")
	}
	if !ok || hash == "" {
		s.recordLoginFailure(ip, now)
		s.writeAuthAudit(ctx, c, auditActionAuthLogin, ip, "error", start)
		return "", "", apperr.Unauthorized("密码错误")
	}
	match, verr := crypto.VerifyPassword(hash, password)
	if verr != nil {
		return "", "", apperr.Internal("服务器内部错误")
	}
	if !match {
		s.recordLoginFailure(ip, now)
		s.writeAuthAudit(ctx, c, auditActionAuthLogin, ip, "error", start)
		return "", "", apperr.Unauthorized("密码错误")
	}
	s.clearLoginFailures(ip)

	token, hashHex, err := crypto.GenerateCookieToken()
	if err != nil {
		return "", "", apperr.Internal("服务器内部错误")
	}
	nowStr := formatTS(now)
	absExpires := now.Add(sessionAbsoluteTTL)
	sess := store.Session{
		IDHash:     hashHex,
		CreatedAt:  nowStr,
		ExpiresAt:  formatTS(absExpires),
		LastSeenAt: nowStr,
	}
	err = s.st.InTx(ctx, func(tx *sql.Tx) error {
		// 顺带清理已过期会话，避免表无限增长
		absCutoff := formatTS(now.Add(-sessionAbsoluteTTL))
		_ = s.st.DeleteExpiredSessions(ctx, tx, nowStr, absCutoff)
		return s.st.InsertSession(ctx, tx, sess)
	})
	if err != nil {
		return "", "", apperr.Internal("服务器内部错误")
	}
	s.writeAuthAudit(ctx, c, auditActionAuthLogin, ip, "ok", start)
	return token, formatTS(absExpires), nil
}

// ValidateSession 校验会话：无效/过期返回 Unauthorized(401)。
//
// 校验成功时刷新 last_seen_at 与 expires_at（空闲 2h 滑动，绝对期 12h 不延长），
// 但采用限频写：距上次刷新不足 sessionRefreshThrottle 时只读不写，
// 避免每个已认证请求都占用唯一的写连接。窗口内的语义与全量刷新一致：
// 绝对期不延长、空闲期以"上次刷新"为基准滑动。
func (s *Service) ValidateSession(ctx context.Context, sessionToken string) error {
	if sessionToken == "" {
		return apperr.Unauthorized("未登录或会话已过期")
	}
	idHash := crypto.HashCookie(sessionToken)
	now := s.nowSec()

	// 常规路径走读连接，不占用写连接。
	sess, err := s.st.GetSession(ctx, s.st.Read(), idHash)
	if err != nil {
		return apperr.Internal("服务器内部错误")
	}
	if sess == nil {
		return apperr.Unauthorized("未登录或会话已过期")
	}
	created, perr := time.Parse(time.RFC3339, sess.CreatedAt)
	if perr != nil {
		s.deleteSession(ctx, idHash)
		return apperr.Unauthorized("未登录或会话已过期")
	}
	storedExpires, perr := time.Parse(time.RFC3339, sess.ExpiresAt)
	if perr != nil {
		s.deleteSession(ctx, idHash)
		return apperr.Unauthorized("未登录或会话已过期")
	}
	absExpires := created.Add(sessionAbsoluteTTL)
	if !now.Before(absExpires) || !now.Before(storedExpires) {
		s.deleteSession(ctx, idHash)
		return apperr.Unauthorized("未登录或会话已过期")
	}

	// 限频写：距上次刷新不足阈值时只读不写。
	lastSeen, lerr := time.Parse(time.RFC3339, sess.LastSeenAt)
	if lerr == nil && now.Sub(lastSeen) < sessionRefreshThrottle {
		return nil
	}

	newExpires := now.Add(sessionIdleTTL)
	if absExpires.Before(newExpires) {
		newExpires = absExpires
	}
	// 防御：expires_at 不得早于 last_seen_at。
	if !newExpires.After(now) {
		newExpires = now.Add(time.Second)
	}
	nowStr := formatTS(now)
	if err := s.st.InTx(ctx, func(tx *sql.Tx) error {
		return s.st.UpdateSession(ctx, tx, idHash, nowStr, formatTS(newExpires))
	}); err != nil {
		return apperr.Internal("服务器内部错误")
	}
	return nil
}

// deleteSession 删除失效会话（低频路径：仅在会话已过期或记录损坏时发生）。
func (s *Service) deleteSession(ctx context.Context, idHash string) {
	if err := s.st.InTx(ctx, func(tx *sql.Tx) error {
		return s.st.DeleteSession(ctx, tx, idHash)
	}); err != nil {
		slog.Warn("删除失效会话失败", "error", err)
	}
}

// Logout 删除当前会话；token 为空或不存在不报错（幂等）。
// 写认证事件审计 auth.logout。
func (s *Service) Logout(ctx context.Context, sessionToken string, c model.Caller) (err error) {
	start := time.Now()
	defer func() {
		result := "ok"
		if err != nil {
			result = "error"
		}
		s.writeAuthAudit(ctx, c, auditActionAuthLogout, c.IP, result, start)
	}()
	if strings.TrimSpace(sessionToken) == "" {
		return nil
	}
	idHash := crypto.HashCookie(sessionToken)
	if err := s.st.InTx(ctx, func(tx *sql.Tx) error {
		return s.st.DeleteSession(ctx, tx, idHash)
	}); err != nil {
		return apperr.Internal("服务器内部错误")
	}
	return nil
}

// ChangePassword 校验原密码后修改管理员密码，并删除除当前会话外的全部会话。
// 写认证事件审计 auth.password_change（成功/失败）。
func (s *Service) ChangePassword(ctx context.Context, sessionToken, oldPassword, newPassword string, c model.Caller) (err error) {
	start := time.Now()
	defer func() {
		result := "ok"
		if err != nil {
			result = "error"
		}
		s.writeAuthAudit(ctx, c, auditActionAuthPasswordChange, c.IP, result, start)
	}()
	if sessionToken == "" {
		return apperr.Unauthorized("未登录或会话已过期")
	}
	idHash := crypto.HashCookie(sessionToken)
	now := s.nowSec()
	// 校验会话有效性（不刷新滑动窗口，避免仅改密请求延长会话）
	sess, err := s.st.GetSession(ctx, s.st.Read(), idHash)
	if err != nil {
		return apperr.Internal("服务器内部错误")
	}
	if sess == nil {
		return apperr.Unauthorized("未登录或会话已过期")
	}
	created, perr := time.Parse(time.RFC3339, sess.CreatedAt)
	if perr != nil {
		return apperr.Unauthorized("未登录或会话已过期")
	}
	storedExpires, perr := time.Parse(time.RFC3339, sess.ExpiresAt)
	if perr != nil {
		return apperr.Unauthorized("未登录或会话已过期")
	}
	if !now.Before(created.Add(sessionAbsoluteTTL)) || !now.Before(storedExpires) {
		return apperr.Unauthorized("未登录或会话已过期")
	}

	hash, ok, err := s.st.GetSetting(ctx, s.st.Read(), settingAdminPasswordHash)
	if err != nil {
		return apperr.Internal("服务器内部错误")
	}
	if !ok || hash == "" {
		return apperr.Unauthorized("未登录或会话已过期")
	}
	match, verr := crypto.VerifyPassword(hash, oldPassword)
	if verr != nil {
		return apperr.Internal("服务器内部错误")
	}
	if !match {
		return apperr.Validation("原密码错误")
	}
	if err := validatePassword(newPassword); err != nil {
		return err
	}
	newHash, err := crypto.HashPassword(newPassword)
	if err != nil {
		return apperr.Internal("服务器内部错误")
	}
	nowStr := formatTS(now)
	err = s.st.InTx(ctx, func(tx *sql.Tx) error {
		if err := s.st.SetSetting(ctx, tx, settingAdminPasswordHash, newHash, nowStr); err != nil {
			return err
		}
		if err := s.st.SetSetting(ctx, tx, settingAdminPasswordUpdatedAt, nowStr, nowStr); err != nil {
			return err
		}
		return s.st.DeleteSessionsExcept(ctx, tx, idHash)
	})
	if err != nil {
		return apperr.Internal("服务器内部错误")
	}
	return nil
}

// Package service 实现业务逻辑：校验、幂等、事务与审计、凭据加解密与脱敏。
// 管理端 REST 与 MCP 工具共用本层，保证行为一致。
package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"apivault/internal/apperr"
	"apivault/internal/audit"
	"apivault/internal/crypto"
	"apivault/internal/model"
	"apivault/internal/store"
)

// 设置键（与技术需求 §4.2 保留键一致）。
const (
	settingAdminPasswordHash      = "admin_password_hash"
	settingAdminPasswordUpdatedAt = "admin_password_updated_at"
	settingSetupCompleted         = "setup_completed"
	settingExpiryWarnDays         = "expiry_warn_days"

	defaultExpiryWarnDays = 14
	exportSchemaVersion   = 2
)

// Config 是 Service 的构造配置。
type Config struct {
	MasterKey            []byte
	SetupToken           string // 首次初始化一次性凭证，可为空
	InitialAdminPassword string // 首次启动初始化密码，可为空
	ExpiryWarnDays       int    // 默认 14
	AppVersion           string
	Now                  func() time.Time // 可选，测试注入；nil 用 time.Now
	DBPath               string
}

// Service 是业务服务层。
type Service struct {
	st     *store.Store
	cipher *crypto.Cipher
	cfg    Config

	setupMu    sync.Mutex
	setupToken string

	loginMu       sync.Mutex
	loginFailures map[string]*loginFailure
}

// New 构造服务：初始化 Cipher；初始化 expiry_warn_days 设置；
// 若未完成初始化且 InitialAdminPassword 非空，则设置管理员密码并标记 setup_completed。
// 数据库打开与迁移由调用方完成（store.Open + Migrate）。
func New(st *store.Store, cfg Config) (*Service, error) {
	if st == nil {
		return nil, errors.New("store 不能为空")
	}
	cp, err := crypto.NewCipher(cfg.MasterKey)
	if err != nil {
		return nil, fmt.Errorf("主密钥无效: %w", err)
	}
	if cfg.ExpiryWarnDays == 0 {
		cfg.ExpiryWarnDays = defaultExpiryWarnDays
	}
	if cfg.ExpiryWarnDays < 1 || cfg.ExpiryWarnDays > 365 {
		return nil, errors.New("expiry_warn_days 必须在 1-365 之间")
	}
	s := &Service{
		st:            st,
		cipher:        cp,
		cfg:           cfg,
		setupToken:    cfg.SetupToken,
		loginFailures: make(map[string]*loginFailure),
	}

	ctx := context.Background()
	nowStr := s.nowStr()

	// 1. 加载/初始化 expiry_warn_days（已存在则以库中值为准）
	if _, ok, err := st.GetSetting(ctx, st.Read(), settingExpiryWarnDays); err != nil {
		return nil, fmt.Errorf("读取设置失败: %w", err)
	} else if !ok {
		days := strconv.Itoa(cfg.ExpiryWarnDays)
		if err := st.InTx(ctx, func(tx *sql.Tx) error {
			return st.SetSetting(ctx, tx, settingExpiryWarnDays, days, nowStr)
		}); err != nil {
			return nil, fmt.Errorf("初始化设置失败: %w", err)
		}
	}

	// 2. 首次启动初始化管理员密码
	complete, err := s.IsSetupComplete(ctx)
	if err != nil {
		return nil, err
	}
	if !complete && cfg.InitialAdminPassword != "" {
		if err := validatePassword(cfg.InitialAdminPassword); err != nil {
			return nil, fmt.Errorf("初始管理员密码不符合策略: %s", err.Error())
		}
		hash, err := crypto.HashPassword(cfg.InitialAdminPassword)
		if err != nil {
			return nil, fmt.Errorf("初始化管理员密码失败: %w", err)
		}
		if err := st.InTx(ctx, func(tx *sql.Tx) error {
			v, ok, err := st.GetSetting(ctx, tx, settingSetupCompleted)
			if err != nil {
				return err
			}
			if ok && v == "true" {
				return nil
			}
			if err := st.SetSetting(ctx, tx, settingAdminPasswordHash, hash, nowStr); err != nil {
				return err
			}
			if err := st.SetSetting(ctx, tx, settingAdminPasswordUpdatedAt, nowStr, nowStr); err != nil {
				return err
			}
			return st.SetSetting(ctx, tx, settingSetupCompleted, "true", nowStr)
		}); err != nil {
			return nil, fmt.Errorf("初始化管理员密码失败: %w", err)
		}
	}
	return s, nil
}

// ---------- 时间与设置辅助 ----------

// now 返回当前时间（优先使用注入的 cfg.Now）。
func (s *Service) now() time.Time {
	if s.cfg.Now != nil {
		return s.cfg.Now()
	}
	return time.Now()
}

// nowSec 返回截断到秒的 UTC 当前时间（与库内 RFC3339 文本精度一致）。
func (s *Service) nowSec() time.Time {
	return s.now().UTC().Truncate(time.Second)
}

// nowStr 返回当前 UTC RFC3339 时间字符串。
func (s *Service) nowStr() string {
	return s.nowSec().Format(time.RFC3339)
}

// formatTS 将时间格式化为 UTC RFC3339 字符串。
func formatTS(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format(time.RFC3339)
}

// expiryWarnDaysQ 从设置表读取到期提醒天数；缺失或非法时回退到配置默认值。
func (s *Service) expiryWarnDaysQ(ctx context.Context, q store.DBTX) (int, error) {
	v, ok, err := s.st.GetSetting(ctx, q, settingExpiryWarnDays)
	if err != nil {
		return 0, err
	}
	if !ok {
		return s.cfg.ExpiryWarnDays, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 1 || n > 365 {
		return s.cfg.ExpiryWarnDays, nil
	}
	return n, nil
}

// expiryThreshold 返回到期判断阈值：now + expiryWarnDays*24h（UTC RFC3339）。
// 凭据 expires_at 非空且 <= 该值视为临近到期（含已过期）。
func (s *Service) expiryThreshold(warnDays int) string {
	return formatTS(s.nowSec().Add(time.Duration(warnDays) * 24 * time.Hour))
}

func isExpiring(expiresAt *string, threshold string) bool {
	return expiresAt != nil && *expiresAt != "" && *expiresAt <= threshold
}

// ---------- 错误与审计辅助 ----------

// toAppErr 保证对外错误统一为 *apperr.Error；非业务错误转为 500 且不泄露内部细节。
func toAppErr(err error) error {
	if err == nil {
		return nil
	}
	if ae, ok := apperr.As(err); ok {
		return ae
	}
	return apperr.Internal("服务器内部错误")
}

func appErrCode(err error) string {
	if ae, ok := apperr.As(err); ok {
		return ae.Code
	}
	return "INTERNAL_ERROR"
}

// durationMS 计算耗时（毫秒，非负）。
func durationMS(start time.Time) int64 {
	d := time.Since(start).Milliseconds()
	if d < 0 {
		return 0
	}
	return d
}

// buildAuditLog 构造审计日志。cause 非空时 status 固定为 error，并在摘要末尾追加错误码。
func (s *Service) buildAuditLog(sourceType string, c model.Caller, action, objType, objID, summary, status string, start time.Time, cause error) *model.AuditLog {
	srcName := c.Name
	if srcName == "" {
		switch sourceType {
		case "admin":
			srcName = "admin"
		case "system":
			srcName = "system"
		}
	}
	if cause != nil {
		status = "error"
		summary = summary + " error=" + appErrCode(cause)
	}
	return &model.AuditLog{
		TS:         s.nowStr(),
		SourceType: sourceType,
		SourceName: srcName,
		Action:     action,
		ObjectType: objType,
		ObjectID:   objID,
		Summary:    audit.Truncate(summary, audit.MaxSummaryLen),
		Status:     status,
		DurationMS: durationMS(start),
		RequestID:  c.RequestID,
	}
}

// insertAdminAudit 在事务内写入管理端成功审计（与业务同事务，失败则业务回滚）。
func (s *Service) insertAdminAudit(ctx context.Context, q store.DBTX, c model.Caller, action, objType, objID, summary string, start time.Time) error {
	l := s.buildAuditLog("admin", c, action, objType, objID, summary, "ok", start, nil)
	_, err := s.st.InsertAudit(ctx, q, l)
	return err
}

// insertMcpAudit 在事务内写入 MCP 成功审计。
func (s *Service) insertMcpAudit(ctx context.Context, q store.DBTX, c model.Caller, action, objType, objID, summary string, start time.Time) error {
	l := s.buildAuditLog("mcp", c, action, objType, objID, summary, "ok", start, nil)
	_, err := s.st.InsertAudit(ctx, q, l)
	return err
}

// auditFailure 独立路径补写失败审计（status=error）：不随业务事务回滚，且不受请求取消影响。
func (s *Service) auditFailure(ctx context.Context, c model.Caller, action, objType, objID, summary string, start time.Time, cause error) {
	s.writeFailureAudit("admin", ctx, c, action, objType, objID, summary, start, cause)
}

func (s *Service) mcpAuditFailure(ctx context.Context, c model.Caller, action, objType, objID, summary string, start time.Time, cause error) {
	s.writeFailureAudit("mcp", ctx, c, action, objType, objID, summary, start, cause)
}

func (s *Service) writeFailureAudit(sourceType string, ctx context.Context, c model.Caller, action, objType, objID, summary string, start time.Time, cause error) {
	if ctx == nil {
		ctx = context.Background()
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	l := s.buildAuditLog(sourceType, c, action, objType, objID, summary, "error", start, cause)
	_, _ = s.st.InsertAudit(actx, s.st.Write(), l)
}

// idStr 将 ID 转为十进制字符串（用于审计 object_id）。
func idStr(id int64) string {
	return strconv.FormatInt(id, 10)
}

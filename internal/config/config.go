// Package config 负责加载与校验运行配置。
// 优先级：环境变量 APIVAULT_* > 二进制同目录 config.json > 默认值。
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"apivault/internal/crypto"
)

// 默认配置值（与技术需求 §9.1 一致）。
const (
	DefaultListenAddr     = "127.0.0.1:8080"
	DefaultDataDir        = "./data"
	DefaultDBFileName     = "apivault.db"
	DefaultReadPoolSize   = 4
	DefaultExpiryWarnDays = 14
	DefaultRateLimitRPM   = 60
	DefaultRateLimitBurst = 20
	DefaultLogLevel       = "info"
)

// Config 是进程生效配置。
type Config struct {
	ListenAddr        string
	DataDir           string
	DBPath            string
	MasterKey         string
	CookieSecure      bool
	AllowedMCPOrigins []string
	RateLimitRPM      int
	RateLimitBurst    int
	// UnauthRateLimitRPM/UnauthRateLimitBurst 是"未认证请求"按客户端 IP 的预鉴权限速。
	// 0 或未设置表示沿用 RateLimitRPM / RateLimitBurst。
	UnauthRateLimitRPM   int
	UnauthRateLimitBurst int
	ExpiryWarnDays       int
	AdminInitialPassword string
	TrustProxy           bool
	LogLevel             string
	ReadPoolSize         int
}

// ParseMasterKey 解析并校验主密钥（base64 解码后须为 32 字节）。
func (c *Config) ParseMasterKey() ([]byte, error) {
	if c == nil {
		return nil, errors.New("配置为空")
	}
	return crypto.ParseMasterKey(c.MasterKey)
}

// fileConfig 是 config.json 的结构，键名为去前缀小写。
type fileConfig struct {
	ListenAddr        *string         `json:"listen_addr"`
	DataDir           *string         `json:"data_dir"`
	DBPath            *string         `json:"db_path"`
	MasterKey         *string         `json:"master_key"`
	CookieSecure      *bool           `json:"cookie_secure"`
	AllowedMCPOrigins json.RawMessage `json:"allowed_mcp_origins"`
	RateLimitRPM      *int            `json:"rate_limit_rpm"`
	RateLimitBurst    *int            `json:"rate_limit_burst"`
	// UnauthRateLimitRPM/UnauthRateLimitBurst 对应未认证请求按 IP 的预鉴权限速；
	// 0 或未设置表示沿用 RateLimitRPM / RateLimitBurst。
	UnauthRateLimitRPM   *int    `json:"unauth_rate_limit_rpm"`
	UnauthRateLimitBurst *int    `json:"unauth_rate_limit_burst"`
	ExpiryWarnDays       *int    `json:"expiry_warn_days"`
	AdminInitialPassword *string `json:"admin_initial_password"`
	TrustProxy           *bool   `json:"trust_proxy"`
	LogLevel             *string `json:"log_level"`
	ReadPoolSize         *int    `json:"read_pool_size"`
}

// Load 从进程环境与二进制同目录 config.json 加载配置。
func Load() (*Config, error) {
	exeDir := ""
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	return LoadFrom(os.Getenv, exeDir)
}

// LoadFrom 是 Load 的可测试实现：getenv 用于读取环境变量，exeDir 为 config.json 所在目录。
func LoadFrom(getenv func(string) string, exeDir string) (*Config, error) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	cfg := &Config{
		ListenAddr:        DefaultListenAddr,
		DataDir:           DefaultDataDir,
		MasterKey:         "",
		AllowedMCPOrigins: []string{},
		RateLimitRPM:      DefaultRateLimitRPM,
		RateLimitBurst:    DefaultRateLimitBurst,
		ExpiryWarnDays:    DefaultExpiryWarnDays,
		LogLevel:          DefaultLogLevel,
		ReadPoolSize:      DefaultReadPoolSize,
	}

	// 1. 读取同目录 config.json（存在才读取）
	if exeDir != "" {
		path := filepath.Join(exeDir, "config.json")
		raw, err := os.ReadFile(path)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("读取配置文件 config.json 失败: %w", err)
			}
		} else if len(strings.TrimSpace(string(raw))) > 0 {
			var fc fileConfig
			if err := json.Unmarshal(raw, &fc); err != nil {
				return nil, fmt.Errorf("解析 config.json 失败: %w", err)
			}
			if err := applyFileConfig(cfg, &fc); err != nil {
				return nil, err
			}
		}
	}

	// 2. 环境变量覆盖
	if err := applyEnvConfig(cfg, getenv); err != nil {
		return nil, err
	}

	// 3. 推导与校验
	if strings.TrimSpace(cfg.DBPath) == "" {
		cfg.DBPath = filepath.Join(cfg.DataDir, DefaultDBFileName)
	}
	cfg.LogLevel = strings.ToLower(strings.TrimSpace(cfg.LogLevel))
	cfg.AllowedMCPOrigins = normalizeOrigins(cfg.AllowedMCPOrigins)
	if err := validate(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func applyFileConfig(cfg *Config, fc *fileConfig) error {
	if fc.ListenAddr != nil {
		cfg.ListenAddr = *fc.ListenAddr
	}
	if fc.DataDir != nil {
		cfg.DataDir = *fc.DataDir
	}
	if fc.DBPath != nil {
		cfg.DBPath = *fc.DBPath
	}
	if fc.MasterKey != nil {
		cfg.MasterKey = *fc.MasterKey
	}
	if fc.CookieSecure != nil {
		cfg.CookieSecure = *fc.CookieSecure
	}
	if fc.TrustProxy != nil {
		cfg.TrustProxy = *fc.TrustProxy
	}
	if fc.RateLimitRPM != nil {
		cfg.RateLimitRPM = *fc.RateLimitRPM
	}
	if fc.RateLimitBurst != nil {
		cfg.RateLimitBurst = *fc.RateLimitBurst
	}
	if fc.UnauthRateLimitRPM != nil {
		cfg.UnauthRateLimitRPM = *fc.UnauthRateLimitRPM
	}
	if fc.UnauthRateLimitBurst != nil {
		cfg.UnauthRateLimitBurst = *fc.UnauthRateLimitBurst
	}
	if fc.ExpiryWarnDays != nil {
		cfg.ExpiryWarnDays = *fc.ExpiryWarnDays
	}
	if fc.AdminInitialPassword != nil {
		cfg.AdminInitialPassword = *fc.AdminInitialPassword
	}
	if fc.LogLevel != nil {
		cfg.LogLevel = *fc.LogLevel
	}
	if fc.ReadPoolSize != nil {
		cfg.ReadPoolSize = *fc.ReadPoolSize
	}
	if len(fc.AllowedMCPOrigins) > 0 {
		origins, err := parseOriginsJSON(fc.AllowedMCPOrigins)
		if err != nil {
			return err
		}
		cfg.AllowedMCPOrigins = origins
	}
	return nil
}

func parseOriginsJSON(raw json.RawMessage) ([]string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		return list, nil
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return strings.Split(single, ","), nil
	}
	return nil, errors.New("config.json 中 allowed_mcp_origins 必须为字符串数组或逗号分隔字符串")
}

func applyEnvConfig(cfg *Config, getenv func(string) string) error {
	if v := strings.TrimSpace(getenv("APIVAULT_LISTEN_ADDR")); v != "" {
		cfg.ListenAddr = v
	}
	if v := getenv("APIVAULT_DATA_DIR"); v != "" {
		cfg.DataDir = strings.TrimSpace(v)
	}
	if v := getenv("APIVAULT_DB_PATH"); v != "" {
		cfg.DBPath = strings.TrimSpace(v)
	}
	if v := getenv("APIVAULT_MASTER_KEY"); v != "" {
		cfg.MasterKey = strings.TrimSpace(v)
	}
	if v := strings.TrimSpace(getenv("APIVAULT_COOKIE_SECURE")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("环境变量 APIVAULT_COOKIE_SECURE 必须为布尔值")
		}
		cfg.CookieSecure = b
	}
	if v, ok := lookupNonEmpty(getenv, "APIVAULT_ALLOWED_MCP_ORIGINS"); ok {
		cfg.AllowedMCPOrigins = strings.Split(v, ",")
	}
	if v := strings.TrimSpace(getenv("APIVAULT_RATE_LIMIT_RPM")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return errors.New("环境变量 APIVAULT_RATE_LIMIT_RPM 必须为整数")
		}
		cfg.RateLimitRPM = n
	}
	if v := strings.TrimSpace(getenv("APIVAULT_RATE_LIMIT_BURST")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return errors.New("环境变量 APIVAULT_RATE_LIMIT_BURST 必须为整数")
		}
		cfg.RateLimitBurst = n
	}
	// 未认证请求（/mcp 预鉴权）的按 IP 限速：0 或未设置表示沿用按 Token 的限流参数。
	if v := strings.TrimSpace(getenv("APIVAULT_UNAUTH_RATE_LIMIT_RPM")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return errors.New("环境变量 APIVAULT_UNAUTH_RATE_LIMIT_RPM 必须为整数")
		}
		cfg.UnauthRateLimitRPM = n
	}
	if v := strings.TrimSpace(getenv("APIVAULT_UNAUTH_RATE_LIMIT_BURST")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return errors.New("环境变量 APIVAULT_UNAUTH_RATE_LIMIT_BURST 必须为整数")
		}
		cfg.UnauthRateLimitBurst = n
	}
	if v := strings.TrimSpace(getenv("APIVAULT_EXPIRY_WARN_DAYS")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return errors.New("环境变量 APIVAULT_EXPIRY_WARN_DAYS 必须为整数")
		}
		cfg.ExpiryWarnDays = n
	}
	if v := getenv("APIVAULT_ADMIN_INITIAL_PASSWORD"); v != "" {
		cfg.AdminInitialPassword = v
	}
	if v := strings.TrimSpace(getenv("APIVAULT_TRUST_PROXY")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return errors.New("环境变量 APIVAULT_TRUST_PROXY 必须为布尔值")
		}
		cfg.TrustProxy = b
	}
	if v := strings.TrimSpace(getenv("APIVAULT_LOG_LEVEL")); v != "" {
		cfg.LogLevel = v
	}
	if v := strings.TrimSpace(getenv("APIVAULT_READ_POOL_SIZE")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return errors.New("环境变量 APIVAULT_READ_POOL_SIZE 必须为整数")
		}
		cfg.ReadPoolSize = n
	}
	return nil
}

// lookupNonEmpty 判断环境变量是否显式设置（非空），用于允许显式覆盖为"空列表"。
func lookupNonEmpty(getenv func(string) string, key string) (string, bool) {
	v, ok := lookupEnv(getenv, key)
	if !ok {
		return "", false
	}
	v = strings.TrimSpace(v)
	if v == "" {
		return "", false
	}
	return v, true
}

// lookupEnv 通过 getenv 判断变量是否存在（getenv 返回空字符串时视为未设置）。
func lookupEnv(getenv func(string) string, key string) (string, bool) {
	v := getenv(key)
	if v == "" {
		return "", false
	}
	return v, true
}

func normalizeOrigins(origins []string) []string {
	out := make([]string, 0, len(origins))
	seen := make(map[string]struct{}, len(origins))
	for _, o := range origins {
		v := strings.TrimSpace(o)
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func validate(cfg *Config) error {
	// 主密钥：必填，base64 解码后须为 32 字节（错误信息不回显密钥）
	if _, err := crypto.ParseMasterKey(cfg.MasterKey); err != nil {
		return fmt.Errorf("APIVAULT_MASTER_KEY 无效: %w", err)
	}
	if err := validateListenAddr(cfg.ListenAddr); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.DataDir) == "" {
		return errors.New("APIVAULT_DATA_DIR 不能为空")
	}
	if strings.TrimSpace(cfg.DBPath) == "" {
		return errors.New("APIVAULT_DB_PATH 不能为空")
	}
	switch cfg.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return errors.New("APIVAULT_LOG_LEVEL 必须为 debug/info/warn/error 之一")
	}
	if cfg.RateLimitRPM < 1 || cfg.RateLimitRPM > 1000000 {
		return errors.New("APIVAULT_RATE_LIMIT_RPM 必须在 1-1000000 之间")
	}
	if cfg.RateLimitBurst < 1 || cfg.RateLimitBurst > 100000 {
		return errors.New("APIVAULT_RATE_LIMIT_BURST 必须在 1-100000 之间")
	}
	// 未认证请求限速：0 表示沿用按 Token 的限流参数；显式设置时按同样区间校验。
	if cfg.UnauthRateLimitRPM < 0 || cfg.UnauthRateLimitRPM > 1000000 {
		return errors.New("APIVAULT_UNAUTH_RATE_LIMIT_RPM 必须在 0-1000000 之间（0 表示沿用 RATE_LIMIT_RPM）")
	}
	if cfg.UnauthRateLimitBurst < 0 || cfg.UnauthRateLimitBurst > 100000 {
		return errors.New("APIVAULT_UNAUTH_RATE_LIMIT_BURST 必须在 0-100000 之间（0 表示沿用 RATE_LIMIT_BURST）")
	}
	if cfg.ExpiryWarnDays < 1 || cfg.ExpiryWarnDays > 365 {
		return errors.New("APIVAULT_EXPIRY_WARN_DAYS 必须在 1-365 之间")
	}
	if cfg.ReadPoolSize < 1 || cfg.ReadPoolSize > 64 {
		return errors.New("APIVAULT_READ_POOL_SIZE 必须在 1-64 之间")
	}
	return nil
}

func validateListenAddr(addr string) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return errors.New("APIVAULT_LISTEN_ADDR 不能为空")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return errors.New("APIVAULT_LISTEN_ADDR 格式无效，应为 host:port（如 127.0.0.1:8080）")
	}
	if host != "" && net.ParseIP(host) == nil && !isValidHostname(host) {
		return errors.New("APIVAULT_LISTEN_ADDR 主机名无效")
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return errors.New("APIVAULT_LISTEN_ADDR 端口必须在 1-65535 之间")
	}
	return nil
}

func isValidHostname(h string) bool {
	if len(h) > 253 {
		return false
	}
	for _, r := range h {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.', r == '_':
		default:
			return false
		}
	}
	return true
}

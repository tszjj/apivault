package config

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validKey() string {
	return base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
}

func envFromMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoadDefaults(t *testing.T) {
	dir := t.TempDir()
	cfg, err := LoadFrom(envFromMap(map[string]string{"APIVAULT_MASTER_KEY": validKey()}), dir)
	if err != nil {
		t.Fatalf("LoadFrom: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:8080" {
		t.Errorf("ListenAddr=%q", cfg.ListenAddr)
	}
	if cfg.DataDir != "./data" {
		t.Errorf("DataDir=%q", cfg.DataDir)
	}
	if cfg.DBPath != filepath.Join("./data", "apivault.db") {
		t.Errorf("DBPath=%q", cfg.DBPath)
	}
	if cfg.ReadPoolSize != 4 || cfg.ExpiryWarnDays != 14 || cfg.RateLimitRPM != 60 || cfg.RateLimitBurst != 20 {
		t.Errorf("默认数值配置异常: %+v", cfg)
	}
	if cfg.LogLevel != "info" || cfg.CookieSecure || cfg.TrustProxy {
		t.Errorf("默认开关配置异常: %+v", cfg)
	}
	if cfg.AllowedMCPOrigins == nil || len(cfg.AllowedMCPOrigins) != 0 {
		t.Errorf("AllowedMCPOrigins 应为非 nil 空切片: %#v", cfg.AllowedMCPOrigins)
	}
	if cfg.AdminInitialPassword != "" {
		t.Errorf("AdminInitialPassword 应为空")
	}
	key, err := cfg.ParseMasterKey()
	if err != nil || len(key) != 32 {
		t.Fatalf("ParseMasterKey: len=%d err=%v", len(key), err)
	}
}

func TestLoadMasterKeyValidation(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadFrom(envFromMap(map[string]string{}), dir); err == nil {
		t.Fatal("缺少主密钥应报错")
	}
	bad := "this-is-not-a-valid-master-key"
	_, err := LoadFrom(envFromMap(map[string]string{"APIVAULT_MASTER_KEY": bad}), dir)
	if err == nil {
		t.Fatal("非法主密钥应报错")
	}
	if strings.Contains(err.Error(), bad) {
		t.Fatalf("错误信息不应回显主密钥: %v", err)
	}
	short := base64.StdEncoding.EncodeToString([]byte("short"))
	if _, err := LoadFrom(envFromMap(map[string]string{"APIVAULT_MASTER_KEY": short}), dir); err == nil {
		t.Fatal("长度不足的主密钥应报错")
	}
}

func TestLoadPrecedenceFileThenEnv(t *testing.T) {
	dir := t.TempDir()
	fileCfg := map[string]any{
		"listen_addr":            "0.0.0.0:9000",
		"data_dir":               filepath.Join(dir, "file-data"),
		"db_path":                filepath.Join(dir, "file.db"),
		"master_key":             validKey(),
		"cookie_secure":          true,
		"allowed_mcp_origins":    []string{"https://a.example", "https://b.example"},
		"rate_limit_rpm":         100,
		"rate_limit_burst":       30,
		"expiry_warn_days":       7,
		"admin_initial_password": "InitPassw0rd!",
		"trust_proxy":            true,
		"log_level":              "DEBUG",
		"read_pool_size":         8,
	}
	raw, _ := json.Marshal(fileCfg)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}

	// 仅配置文件
	cfg, err := LoadFrom(envFromMap(map[string]string{}), dir)
	if err != nil {
		t.Fatalf("LoadFrom file: %v", err)
	}
	if cfg.ListenAddr != "0.0.0.0:9000" || cfg.DataDir != filepath.Join(dir, "file-data") || cfg.DBPath != filepath.Join(dir, "file.db") {
		t.Errorf("文件配置未生效: %+v", cfg)
	}
	if !cfg.CookieSecure || !cfg.TrustProxy || cfg.RateLimitRPM != 100 || cfg.RateLimitBurst != 30 || cfg.ExpiryWarnDays != 7 || cfg.ReadPoolSize != 8 {
		t.Errorf("文件配置未生效: %+v", cfg)
	}
	if cfg.LogLevel != "debug" {
		t.Errorf("LogLevel 应规范化为小写: %q", cfg.LogLevel)
	}
	if cfg.AdminInitialPassword != "InitPassw0rd!" {
		t.Errorf("AdminInitialPassword 未生效")
	}
	if len(cfg.AllowedMCPOrigins) != 2 || cfg.AllowedMCPOrigins[0] != "https://a.example" {
		t.Errorf("AllowedMCPOrigins=%#v", cfg.AllowedMCPOrigins)
	}

	// 环境变量覆盖
	env := map[string]string{
		"APIVAULT_LISTEN_ADDR":            "127.0.0.1:7000",
		"APIVAULT_DATA_DIR":               filepath.Join(dir, "env-data"),
		"APIVAULT_DB_PATH":                filepath.Join(dir, "env.db"),
		"APIVAULT_MASTER_KEY":             validKey(),
		"APIVAULT_COOKIE_SECURE":          "false",
		"APIVAULT_ALLOWED_MCP_ORIGINS":    "https://c.example, https://d.example ,",
		"APIVAULT_RATE_LIMIT_RPM":         "10",
		"APIVAULT_RATE_LIMIT_BURST":       "5",
		"APIVAULT_EXPIRY_WARN_DAYS":       "30",
		"APIVAULT_ADMIN_INITIAL_PASSWORD": "OtherPassw0rd!",
		"APIVAULT_TRUST_PROXY":            "0",
		"APIVAULT_LOG_LEVEL":              "warn",
		"APIVAULT_READ_POOL_SIZE":         "2",
	}
	cfg, err = LoadFrom(envFromMap(env), dir)
	if err != nil {
		t.Fatalf("LoadFrom env: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:7000" || cfg.DBPath != filepath.Join(dir, "env.db") || cfg.DataDir != filepath.Join(dir, "env-data") {
		t.Errorf("环境变量未覆盖: %+v", cfg)
	}
	if cfg.CookieSecure || cfg.TrustProxy {
		t.Errorf("布尔环境变量未覆盖: %+v", cfg)
	}
	if cfg.RateLimitRPM != 10 || cfg.RateLimitBurst != 5 || cfg.ExpiryWarnDays != 30 || cfg.ReadPoolSize != 2 {
		t.Errorf("数值环境变量未覆盖: %+v", cfg)
	}
	if cfg.LogLevel != "warn" || cfg.AdminInitialPassword != "OtherPassw0rd!" {
		t.Errorf("环境变量未覆盖: %+v", cfg)
	}
	if len(cfg.AllowedMCPOrigins) != 2 || cfg.AllowedMCPOrigins[0] != "https://c.example" || cfg.AllowedMCPOrigins[1] != "https://d.example" {
		t.Errorf("AllowedMCPOrigins=%#v", cfg.AllowedMCPOrigins)
	}
}

// TestUnauthRateLimitEnv 验证未认证请求限速环境变量：默认 0（沿用按 Token 的限流参数），可显式覆盖。
func TestUnauthRateLimitEnv(t *testing.T) {
	dir := t.TempDir()

	// 默认：0 表示沿用
	cfg, err := LoadFrom(envFromMap(map[string]string{"APIVAULT_MASTER_KEY": validKey()}), dir)
	if err != nil {
		t.Fatalf("LoadFrom: %v", err)
	}
	if cfg.UnauthRateLimitRPM != 0 || cfg.UnauthRateLimitBurst != 0 {
		t.Fatalf("未认证限速默认应为 0（沿用按 Token 的限流参数）: %+v", cfg)
	}

	// 显式覆盖
	env := map[string]string{
		"APIVAULT_MASTER_KEY":              validKey(),
		"APIVAULT_UNAUTH_RATE_LIMIT_RPM":   "120",
		"APIVAULT_UNAUTH_RATE_LIMIT_BURST": "40",
	}
	cfg, err = LoadFrom(envFromMap(env), dir)
	if err != nil {
		t.Fatalf("LoadFrom: %v", err)
	}
	if cfg.UnauthRateLimitRPM != 120 || cfg.UnauthRateLimitBurst != 40 {
		t.Fatalf("未认证限速环境变量未生效: %+v", cfg)
	}

	// 非法值应报错
	for _, bad := range []map[string]string{
		{"APIVAULT_UNAUTH_RATE_LIMIT_RPM": "abc"},
		{"APIVAULT_UNAUTH_RATE_LIMIT_BURST": "abc"},
		{"APIVAULT_UNAUTH_RATE_LIMIT_RPM": "-1"},
		{"APIVAULT_UNAUTH_RATE_LIMIT_BURST": "-1"},
		{"APIVAULT_UNAUTH_RATE_LIMIT_RPM": "1000001"},
		{"APIVAULT_UNAUTH_RATE_LIMIT_BURST": "100001"},
	} {
		bad["APIVAULT_MASTER_KEY"] = validKey()
		if _, err := LoadFrom(envFromMap(bad), dir); err == nil {
			t.Errorf("非法未认证限速配置应报错: %+v", bad)
		}
	}
}

func TestUnauthRateLimitInConfigFile(t *testing.T) {
	dir := t.TempDir()
	raw := []byte(`{"master_key":"` + validKey() + `","unauth_rate_limit_rpm":120,"unauth_rate_limit_burst":40}`)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}
	cfg, err := LoadFrom(envFromMap(nil), dir)
	if err != nil {
		t.Fatalf("LoadFrom: %v", err)
	}
	if cfg.UnauthRateLimitRPM != 120 || cfg.UnauthRateLimitBurst != 40 {
		t.Fatalf("config.json 中的未认证限速键未生效: %+v", cfg)
	}
	// 环境变量优先级高于 config.json
	cfg, err = LoadFrom(envFromMap(map[string]string{
		"APIVAULT_MASTER_KEY":              validKey(),
		"APIVAULT_UNAUTH_RATE_LIMIT_RPM":   "7",
		"APIVAULT_UNAUTH_RATE_LIMIT_BURST": "3",
	}), dir)
	if err != nil {
		t.Fatalf("LoadFrom: %v", err)
	}
	if cfg.UnauthRateLimitRPM != 7 || cfg.UnauthRateLimitBurst != 3 {
		t.Fatalf("环境变量应覆盖 config.json 中的未认证限速键: %+v", cfg)
	}
}

func TestOriginsAsCommaStringInFile(t *testing.T) {
	dir := t.TempDir()
	raw := []byte(`{"master_key":"` + validKey() + `","allowed_mcp_origins":"https://x.example, https://y.example"}`)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFrom(envFromMap(nil), dir)
	if err != nil {
		t.Fatalf("LoadFrom: %v", err)
	}
	if len(cfg.AllowedMCPOrigins) != 2 || cfg.AllowedMCPOrigins[1] != "https://y.example" {
		t.Errorf("AllowedMCPOrigins=%#v", cfg.AllowedMCPOrigins)
	}
}

func TestDBPathDerivedFromDataDir(t *testing.T) {
	dir := t.TempDir()
	env := map[string]string{"APIVAULT_MASTER_KEY": validKey(), "APIVAULT_DATA_DIR": filepath.Join(dir, "d")}
	cfg, err := LoadFrom(envFromMap(env), dir)
	if err != nil {
		t.Fatalf("LoadFrom: %v", err)
	}
	if cfg.DBPath != filepath.Join(dir, "d", "apivault.db") {
		t.Errorf("DBPath=%q", cfg.DBPath)
	}
}

func TestInvalidConfigs(t *testing.T) {
	dir := t.TempDir()
	base := func(extra map[string]string) map[string]string {
		m := map[string]string{"APIVAULT_MASTER_KEY": validKey()}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	cases := []struct {
		name string
		env  map[string]string
	}{
		{"listen no port", base(map[string]string{"APIVAULT_LISTEN_ADDR": "localhost"})},
		{"listen bad port", base(map[string]string{"APIVAULT_LISTEN_ADDR": "127.0.0.1:abc"})},
		{"listen port range", base(map[string]string{"APIVAULT_LISTEN_ADDR": "127.0.0.1:70000"})},
		{"listen port zero", base(map[string]string{"APIVAULT_LISTEN_ADDR": "127.0.0.1:0"})},
		{"listen bad host", base(map[string]string{"APIVAULT_LISTEN_ADDR": "bad host!:8080"})},
		{"log level", base(map[string]string{"APIVAULT_LOG_LEVEL": "trace"})},
		{"rpm", base(map[string]string{"APIVAULT_RATE_LIMIT_RPM": "0"})},
		{"rpm non-int", base(map[string]string{"APIVAULT_RATE_LIMIT_RPM": "abc"})},
		{"burst", base(map[string]string{"APIVAULT_RATE_LIMIT_BURST": "-1"})},
		{"expiry low", base(map[string]string{"APIVAULT_EXPIRY_WARN_DAYS": "0"})},
		{"expiry high", base(map[string]string{"APIVAULT_EXPIRY_WARN_DAYS": "366"})},
		{"read pool", base(map[string]string{"APIVAULT_READ_POOL_SIZE": "0"})},
		{"read pool high", base(map[string]string{"APIVAULT_READ_POOL_SIZE": "65"})},
		{"cookie bool", base(map[string]string{"APIVAULT_COOKIE_SECURE": "yes-please"})},
		{"trust bool", base(map[string]string{"APIVAULT_TRUST_PROXY": "nope"})},
		{"empty data dir", base(map[string]string{"APIVAULT_DATA_DIR": "   "})},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := LoadFrom(envFromMap(c.env), dir); err == nil {
				t.Fatalf("期望配置校验失败: %v", c.env)
			}
		})
	}
}

func TestMalformedConfigFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFrom(envFromMap(map[string]string{"APIVAULT_MASTER_KEY": validKey()}), dir); err == nil {
		t.Fatal("损坏的 config.json 应报错")
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"allowed_mcp_origins":123}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFrom(envFromMap(map[string]string{"APIVAULT_MASTER_KEY": validKey()}), dir); err == nil {
		t.Fatal("allowed_mcp_origins 类型错误应报错")
	}
}

func TestListenAddrVariants(t *testing.T) {
	dir := t.TempDir()
	for _, addr := range []string{":8080", "0.0.0.0:8080", "[::1]:8080", "localhost:8080"} {
		env := map[string]string{"APIVAULT_MASTER_KEY": validKey(), "APIVAULT_LISTEN_ADDR": addr}
		if _, err := LoadFrom(envFromMap(env), dir); err != nil {
			t.Errorf("合法监听地址 %q 被拒绝: %v", addr, err)
		}
	}
}

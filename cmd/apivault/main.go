// apivault 是 API 资产管理工具的进程入口：管理端 REST、内嵌前端与无状态 MCP 端点运行在同一进程中。
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"apivault/internal/config"
	"apivault/internal/crypto"
	"apivault/internal/httpapi"
	"apivault/internal/mcpserver"
	"apivault/internal/service"
	"apivault/internal/store"
)

// 版本信息通过 -ldflags "-X main.version=... -X main.commit=... -X main.date=..." 注入。
var (
	version = "dev"
	commit  = "unknown"
	date    = "unknown"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func usage() {
	fmt.Fprint(os.Stdout, `apivault - API 资产管理工具

用法:
  apivault [serve]                  启动服务（默认子命令）
  apivault keygen                   生成 base64 编码的 32 字节主密钥
  apivault version                  打印版本信息
  apivault backup --out <path>      在线备份数据库到指定文件

环境变量与配置文件见部署文档；主密钥通过 APIVAULT_MASTER_KEY 提供。
`)
}

func run(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "-h", "--help", "help":
			usage()
			return 0
		case "-v", "--version":
			return runVersion()
		}
	}

	cmd := "serve"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd = args[0]
		rest = args[1:]
	}

	switch cmd {
	case "serve":
		return runServe()
	case "keygen":
		return runKeygen()
	case "version":
		return runVersion()
	case "backup":
		return runBackup(rest)
	default:
		fmt.Fprintf(os.Stderr, "未知子命令: %s\n\n", cmd)
		usage()
		return 2
	}
}

func runVersion() int {
	fmt.Printf("apivault %s (%s, %s)\n", version, commit, date)
	return 0
}

// setupLogger 按配置的日志级别初始化全局 slog：Text 格式输出到 stderr，字段含 ts/level/msg/request_id。
func setupLogger(level string) {
	lvl := slog.LevelInfo
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		lvl = slog.LevelDebug
	case "info", "":
		lvl = slog.LevelInfo
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	}
	h := slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: lvl,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) != 0 {
				return a
			}
			switch a.Key {
			case slog.TimeKey:
				a.Key = "ts"
			case slog.LevelKey:
				if l, ok := a.Value.Any().(slog.Level); ok {
					a.Value = slog.StringValue(strings.ToLower(l.String()))
				}
			}
			return a
		},
	})
	slog.SetDefault(slog.New(h))
}

// generateSetupToken 生成一次性初始化令牌（32 随机字节 base64url，无填充）。
func generateSetupToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func runKeygen() int {
	key, err := crypto.GenerateMasterKey()
	if err != nil {
		fmt.Fprintf(os.Stderr, "生成主密钥失败: %v\n", err)
		return 1
	}
	fmt.Println(key)
	return 0
}

func runServe() int {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "配置错误: %v\n", err)
		return 1
	}
	setupLogger(cfg.LogLevel)
	logger := slog.Default()

	// 1) 准备数据目录与数据库目录。
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		logger.Error("创建数据目录失败", "data_dir", cfg.DataDir, "error", err)
		return 1
	}
	if dir := filepath.Dir(cfg.DBPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			logger.Error("创建数据库目录失败", "db_path", cfg.DBPath, "error", err)
			return 1
		}
	}

	masterKey, err := cfg.ParseMasterKey()
	if err != nil {
		logger.Error("主密钥无效", "error", err)
		return 1
	}

	// 2) 打开数据库并执行迁移。
	st, err := store.Open(cfg.DBPath, cfg.ReadPoolSize)
	if err != nil {
		logger.Error("打开数据库失败", "db_path", cfg.DBPath, "error", err)
		return 1
	}
	dbClosed := false
	defer func() {
		if !dbClosed {
			if err := st.Close(); err != nil {
				logger.Error("关闭数据库失败", "error", err)
			}
		}
	}()

	ctx := context.Background()
	applied, err := st.Migrate(ctx)
	if err != nil {
		logger.Error("数据库迁移失败", "db_path", cfg.DBPath, "error", err)
		return 1
	}
	logger.Info("数据库已就绪", "db_path", cfg.DBPath, "migrations_applied", applied)

	// 3) 构造服务层。未配置初始密码时先生成候选 setup token；仅在确认尚未初始化后才输出到日志。
	setupToken := ""
	if cfg.AdminInitialPassword == "" {
		setupToken, err = generateSetupToken()
		if err != nil {
			logger.Error("生成初始化令牌失败", "error", err)
			return 1
		}
	}
	svc, err := service.New(st, service.Config{
		MasterKey:            masterKey,
		SetupToken:           setupToken,
		InitialAdminPassword: cfg.AdminInitialPassword,
		ExpiryWarnDays:       cfg.ExpiryWarnDays,
		AppVersion:           version,
		DBPath:               cfg.DBPath,
	})
	if err != nil {
		logger.Error("初始化服务失败", "error", err)
		return 1
	}
	complete, err := svc.IsSetupComplete(ctx)
	if err != nil {
		logger.Error("检查初始化状态失败", "error", err)
		return 1
	}

	// 启动日志仅输出非敏感配置；主密钥、初始密码、setup token 明文绝不写入常规配置日志。
	logger.Info("apivault 启动配置",
		"version", version,
		"listen_addr", cfg.ListenAddr,
		"data_dir", cfg.DataDir,
		"db_path", cfg.DBPath,
		"log_level", cfg.LogLevel,
		"cookie_secure", cfg.CookieSecure,
		"trust_proxy", cfg.TrustProxy,
		"rate_limit_rpm", cfg.RateLimitRPM,
		"rate_limit_burst", cfg.RateLimitBurst,
		"expiry_warn_days", cfg.ExpiryWarnDays,
		"read_pool_size", cfg.ReadPoolSize,
		"setup_complete", complete,
	)
	if setupToken != "" && !complete {
		logger.Warn("首次启动：管理员尚未初始化，请使用一次性 setup_token 完成初始化（仅本次启动有效）", "setup_token", setupToken)
	}

	// 4) 组装路由：/mcp 交给 MCP 处理器，其余交给管理端（API + 静态资源 + 探针）。
	admin := httpapi.New(svc, httpapi.Config{
		CookieSecure: cfg.CookieSecure,
		TrustProxy:   cfg.TrustProxy,
	})
	mcpSrv := mcpserver.New(svc, mcpserver.Config{
		AllowedOrigins:       cfg.AllowedMCPOrigins,
		RateLimitRPM:         cfg.RateLimitRPM,
		RateLimitBurst:       cfg.RateLimitBurst,
		UnauthRateLimitRPM:   cfg.UnauthRateLimitRPM,
		UnauthRateLimitBurst: cfg.UnauthRateLimitBurst,
		TrustProxy:           cfg.TrustProxy,
		Version:              version,
	})
	root := http.NewServeMux()
	root.Handle("/mcp", mcpSrv.Handler())
	root.Handle("/", admin.Handler())

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		logger.Error("监听端口失败", "listen_addr", cfg.ListenAddr, "error", err)
		return 1
	}

	httpSrv := &http.Server{
		Handler:           root,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- httpSrv.Serve(ln)
	}()
	logger.Info("apivault 服务已启动", "listen_addr", ln.Addr().String(), "version", version)

	// 5) 等待退出信号，优雅关闭（最长 15s）后关闭数据库。
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	exitCode := 0
	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("HTTP 服务异常退出", "error", err)
			exitCode = 1
		}
	case <-sigCtx.Done():
		logger.Info("收到退出信号，开始优雅关闭")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		err := httpSrv.Shutdown(shutdownCtx)
		cancel()
		if err != nil {
			logger.Error("优雅关闭超时或失败，强制关闭连接", "error", err)
			_ = httpSrv.Close()
		}
		logger.Info("HTTP 服务已停止接收请求")
	}

	if err := st.Close(); err != nil {
		logger.Error("关闭数据库失败", "error", err)
		if exitCode == 0 {
			exitCode = 1
		}
	}
	dbClosed = true
	logger.Info("数据库已关闭，进程退出", "exit_code", exitCode)
	return exitCode
}

func runBackup(args []string) int {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	out := fs.String("out", "", "备份输出文件路径")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 || strings.TrimSpace(*out) == "" {
		fmt.Fprintln(os.Stderr, "用法: apivault backup --out <path>")
		return 2
	}

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "配置错误: %v\n", err)
		return 1
	}
	setupLogger(cfg.LogLevel)
	logger := slog.Default()

	if _, err := os.Stat(cfg.DBPath); err != nil {
		logger.Error("数据库文件不可用", "db_path", cfg.DBPath, "error", err)
		return 1
	}
	outPath := strings.TrimSpace(*out)
	if dir := filepath.Dir(outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			logger.Error("创建备份目录失败", "out", outPath, "error", err)
			return 1
		}
	}

	st, err := store.Open(cfg.DBPath, 1)
	if err != nil {
		logger.Error("打开数据库失败", "db_path", cfg.DBPath, "error", err)
		return 1
	}
	defer func() {
		if err := st.Close(); err != nil {
			logger.Error("关闭数据库失败", "error", err)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := st.VacuumInto(ctx, outPath); err != nil {
		logger.Error("在线备份失败", "out", outPath, "error", err)
		return 1
	}
	fmt.Printf("备份完成: %s\n", outPath)
	return 0
}

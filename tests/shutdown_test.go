package tests

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"apivault/internal/model"
)

// TestGracefulShutdownOnSignal 验证契约 §6 的优雅关闭路径：
// 收到退出信号后进程自行在 15s 内退出（退出码 0、日志含优雅关闭与关库），
// 且重启后数据完整可读（说明 WAL 正常 checkpoint、数据库未损坏）。
func TestGracefulShutdownOnSignal(t *testing.T) {
	bin := testBinary(t)
	dir := t.TempDir()
	host := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	base := "http://" + host
	masterKey := newMasterKey()
	password := "Admin" + randomHex(4) + "9a"
	logPath := filepath.Join(dir, "shutdown-server.log")

	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("打开日志文件失败: %v", err)
	}

	cmd := exec.Command(bin, "serve")
	cmd.Dir = dir
	cmd.Env = append(baseEnv(),
		"APIVAULT_LISTEN_ADDR="+host,
		"APIVAULT_DATA_DIR="+dir,
		"APIVAULT_DB_PATH="+filepath.Join(dir, "apivault.db"),
		"APIVAULT_MASTER_KEY="+masterKey,
		"APIVAULT_ADMIN_INITIAL_PASSWORD="+password,
		"APIVAULT_LOG_LEVEL=info",
	)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	prepareForSignal(cmd)

	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		t.Fatalf("启动服务进程失败: %v", err)
	}

	done := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		close(done)
	}()
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
		_ = logFile.Close()
	}()

	// 等待就绪（进程提前退出视为失败）
	deadline := time.Now().Add(20 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		select {
		case <-done:
			t.Fatalf("服务进程提前退出（%v），日志：\n%s", waitErr, readLogFile(logPath))
		default:
		}
		if probeHealth(base) {
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("等待服务就绪超时，日志：\n%s", readLogFile(logPath))
	}

	c := newClient(t, base, true)
	c.mustLogin(password)
	createTestService(t, c, "shutdown-check", nil)

	if err := sendShutdownSignal(t, cmd); err != nil {
		t.Skipf("当前环境无法向子进程发送控制台信号，跳过信号路径验证：%v", err)
	}

	select {
	case <-done:
		if waitErr != nil {
			t.Fatalf("收到信号后进程退出码非零：%v，日志：\n%s", waitErr, readLogFile(logPath))
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("收到信号后 20s 内进程未退出，日志：\n%s", readLogFile(logPath))
	}

	logText := readLogFile(logPath)
	for _, want := range []string{"收到退出信号", "数据库已关闭"} {
		if !strings.Contains(logText, want) {
			t.Errorf("日志缺少 %q，优雅关闭路径可能未生效；日志：\n%s", want, logText)
		}
	}

	// 重启同一数据目录，验证数据完整可读
	srv := startServer(t, serverOpts{
		InitialAdminPassword: password,
		MasterKey:            masterKey,
		DataDir:              dir,
	})
	c2 := newClient(t, srv.BaseURL, true)
	c2.mustLogin(password)
	var resp struct {
		Items []model.Service `json:"items"`
		Total int             `json:"total"`
	}
	c2.get("/api/v1/services?q=shutdown-check").expect(t, 200).decode(t, &resp)
	if resp.Total != 1 || len(resp.Items) != 1 || resp.Items[0].Name != "shutdown-check" {
		t.Fatalf("重启后数据不完整：total=%d items=%d", resp.Total, len(resp.Items))
	}
}

func readLogFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}

func probeHealth(base string) bool {
	hc := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := hc.Get(base + "/healthz")
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode == http.StatusOK
}

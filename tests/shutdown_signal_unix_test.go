//go:build !windows

package tests

import (
	"os/exec"
	"syscall"
	"testing"
)

// prepareForSignal 在非 Windows 平台无需特殊处理。
func prepareForSignal(cmd *exec.Cmd) {}

// sendShutdownSignal 发送 SIGTERM（与 main 中 signal.NotifyContext 监听的一致）。
func sendShutdownSignal(t *testing.T, cmd *exec.Cmd) error {
	t.Helper()
	return cmd.Process.Signal(syscall.SIGTERM)
}

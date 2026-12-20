//go:build windows

package tests

import (
	"os/exec"
	"syscall"
	"testing"
)

// prepareForSignal 让子进程拥有独立进程组（CREATE_NEW_PROCESS_GROUP），
// 这样 CTRL_BREAK_EVENT 只会投递给被测进程，不会影响 go test 自身。
func prepareForSignal(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x00000200}
}

// sendShutdownSignal 向子进程组发送 CTRL_BREAK_EVENT（Go 运行时将其映射为 os.Interrupt）。
func sendShutdownSignal(t *testing.T, cmd *exec.Cmd) error {
	t.Helper()
	proc := syscall.NewLazyDLL("kernel32.dll").NewProc("GenerateConsoleCtrlEvent")
	r1, _, callErr := proc.Call(uintptr(1), uintptr(cmd.Process.Pid)) // CTRL_BREAK_EVENT = 1
	if r1 == 0 {
		if callErr != nil {
			return callErr
		}
		return syscall.EINVAL
	}
	return nil
}

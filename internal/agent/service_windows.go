//go:build windows

package agent

import (
	"context"
	"fmt"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows/svc"
)

const winServiceName = "TrusterAgent"

type winServiceHandler struct {
	runFn func(ctx context.Context)
}

func (h *winServiceHandler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	s <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.runFn(ctx)
	}()

	s <- svc.Status{State: svc.Running, Accepts: accepted}

	for {
		select {
		case <-done:
			s <- svc.Status{State: svc.Stopped}
			return false, 0
		case req := <-r:
			switch req.Cmd {
			case svc.Interrogate:
				s <- req.CurrentStatus
			case svc.Stop, svc.Shutdown:
				s <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(10 * time.Second):
				}
				s <- svc.Status{State: svc.Stopped}
				return false, 0
			}
		}
	}
}

// RunPlatformLoop runs either under Windows Service Control Manager or interactively in a console.
func RunPlatformLoop(runFn func(ctx context.Context)) error {
	isSvc, err := svc.IsWindowsService()
	if err == nil && isSvc {
		return svc.Run(winServiceName, &winServiceHandler{runFn: runFn})
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	runFn(ctx)
	return nil
}

// InstallService registers and starts TrusterAgent as a native Windows Service.
func InstallService(binaryPath, configPath string) error {
	_, _ = exec.Command("sc.exe", "stop", winServiceName).CombinedOutput()
	_, _ = exec.Command("sc.exe", "delete", winServiceName).CombinedOutput()
	time.Sleep(1 * time.Second)

	binArg := fmt.Sprintf(`"%s" run --config "%s"`, binaryPath, configPath)
	out, err := exec.Command("sc.exe", "create", winServiceName,
		"binPath=", binArg,
		"start=", "auto",
		"DisplayName=", "Truster Certificate Trust Agent",
	).CombinedOutput()
	if err != nil {
		return fmt.Errorf("sc create failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	_, _ = exec.Command("sc.exe", "description", winServiceName,
		"Synchronizes trusted root certificates managed by Truster into LocalMachine\\Root.").CombinedOutput()
	_, _ = exec.Command("sc.exe", "failure", winServiceName,
		"reset=", "86400", "actions=", "restart/10000/restart/30000/restart/60000").CombinedOutput()

	if out, err := exec.Command("sc.exe", "start", winServiceName).CombinedOutput(); err != nil {
		return fmt.Errorf("sc start failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// UninstallService stops and removes the TrusterAgent Windows Service.
func UninstallService() error {
	_, _ = exec.Command("sc.exe", "stop", winServiceName).CombinedOutput()
	out, err := exec.Command("sc.exe", "delete", winServiceName).CombinedOutput()
	if err != nil && !strings.Contains(strings.ToLower(string(out)), "1060") {
		return fmt.Errorf("sc delete failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

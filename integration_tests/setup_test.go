//go:build integration

package integrationtests

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	nginx130ModernPort   = "443"
	nginx130PQCPort      = "2443"
	nginx130HTTPPort     = "8080"
	nginx130DHEPort      = "1443"
	nginx130DHEChainPort = "1444"
	nginx130ExpiredPort  = "1445"
	nginx130AIAPort      = "1446"
	nginx129TLS12DHEPort = "3443"
	nginx129TLS11DHEPort = "4443"
	nginx129TLS10DHEPort = "5443"
	postfixPort25        = "25"
	postfixPort587       = "587"
	mariadbPort          = "3306"
)

type serviceProbe struct {
	addr    string
	timeout time.Duration
	wait    func(addr string, timeout time.Duration) error
}

var serviceProbes = []serviceProbe{
	{addr: "127.0.0.1:" + nginx130ModernPort, timeout: 30 * time.Second, wait: waitForTCP},
	{addr: "127.0.0.1:" + nginx130PQCPort, timeout: 30 * time.Second, wait: waitForTCP},
	{addr: "127.0.0.1:" + nginx130HTTPPort, timeout: 30 * time.Second, wait: waitForTCP},
	{addr: "127.0.0.1:" + nginx130DHEPort, timeout: 30 * time.Second, wait: waitForTCP},
	{addr: "127.0.0.1:" + nginx130DHEChainPort, timeout: 30 * time.Second, wait: waitForTCP},
	{addr: "127.0.0.1:" + nginx130ExpiredPort, timeout: 30 * time.Second, wait: waitForTCP},
	{addr: "127.0.0.1:" + nginx130AIAPort, timeout: 30 * time.Second, wait: waitForTCP},
	{addr: "127.0.0.1:" + nginx129TLS12DHEPort, timeout: 30 * time.Second, wait: waitForTCP},
	{addr: "127.0.0.1:" + nginx129TLS11DHEPort, timeout: 30 * time.Second, wait: waitForTCP},
	{addr: "127.0.0.1:" + nginx129TLS10DHEPort, timeout: 30 * time.Second, wait: waitForTCP},
	{addr: "127.0.0.1:" + postfixPort25, timeout: 30 * time.Second, wait: waitForSMTPBanner},
	{addr: "127.0.0.1:" + postfixPort587, timeout: 30 * time.Second, wait: waitForSMTPBanner},
	{addr: "127.0.0.1:" + mariadbPort, timeout: 45 * time.Second, wait: waitForMySQLGreeting},
}

var (
	composeDir  string
	composeFile string
	cleanupOnce sync.Once
)

func initComposePaths() error {
	dir, err := integrationTestDir()
	if err != nil {
		return err
	}

	composeDir = dir
	composeFile = filepath.Join(dir, "docker-compose.yml")

	return nil
}

func runDockerCompose(args ...string) error {
	cmdArgs := append([]string{"compose", "-f", composeFile}, args...)
	cmd := exec.Command("docker", cmdArgs...)
	cmd.Dir = composeDir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	return cmd.Run()
}

func cleanupDockerCompose() {
	cleanupOnce.Do(func() {
		fmt.Println("=== Integration Tests Teardown: Stopping Docker Compose ===")
		_ = runDockerCompose("down")
	})
}

// TestMain manages the lifecycle of docker compose services for integration tests.
func TestMain(m *testing.M) {
	if err := initComposePaths(); err != nil {
		fmt.Printf("Failed to resolve Docker Compose paths: %v\n", err)
		os.Exit(1)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	go func() {
		sig := <-sigCh
		fmt.Printf("\nReceived signal %s; stopping Docker Compose...\n", sig)
		cleanupDockerCompose()
		os.Exit(130)
	}()

	fmt.Println("=== Integration Tests Setup: Starting Docker Compose ===")

	if err := runDockerCompose("up", "-d"); err != nil {
		fmt.Printf("Failed to start docker compose services: %v\n", err)
		cleanupDockerCompose()
		signal.Stop(sigCh)
		os.Exit(1)
	}

	fmt.Println("Waiting for all services to become ready...")

	for _, svc := range serviceProbes {
		if err := svc.wait(svc.addr, svc.timeout); err != nil {
			fmt.Printf("Service at %s failed to become ready: %v\n", svc.addr, err)
			cleanupDockerCompose()
			signal.Stop(sigCh)
			os.Exit(1)
		}
	}

	fmt.Println("All services are ready!")

	code := m.Run()
	cleanupDockerCompose()
	signal.Stop(sigCh)
	os.Exit(code)
}

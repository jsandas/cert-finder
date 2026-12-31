//go:build integration

package integrationtests

import (
	"fmt"
	"os"
	"os/exec"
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

var allAddrs = []string{
	"127.0.0.1:" + nginx130ModernPort,
	"127.0.0.1:" + nginx130PQCPort,
	"127.0.0.1:" + nginx130HTTPPort,
	"127.0.0.1:" + nginx130DHEPort,
	"127.0.0.1:" + nginx130DHEChainPort,
	"127.0.0.1:" + nginx130ExpiredPort,
	"127.0.0.1:" + nginx130AIAPort,
	"127.0.0.1:" + nginx129TLS12DHEPort,
	"127.0.0.1:" + nginx129TLS11DHEPort,
	"127.0.0.1:" + nginx129TLS10DHEPort,
	"127.0.0.1:" + postfixPort25,
	"127.0.0.1:" + postfixPort587,
	"127.0.0.1:" + mariadbPort,
}

func runDockerCompose(args ...string) error {
	cmd := exec.Command("docker", append([]string{"compose"}, args...)...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	return cmd.Run()
}

func cleanupDockerCompose() {
	fmt.Println("=== Integration Tests Teardown: Stopping Docker Compose ===")
	_ = runDockerCompose("down")
}

// TestMain manages the lifecycle of docker compose services for integration tests.
func TestMain(m *testing.M) {
	fmt.Println("=== Integration Tests Setup: Starting Docker Compose ===")

	if err := runDockerCompose("up", "-d"); err != nil {
		fmt.Printf("Failed to start docker compose services: %v\n", err)
		cleanupDockerCompose()
		os.Exit(1)
	}

	fmt.Println("Waiting for all service ports to become ready...")

	for _, addr := range allAddrs {
		if err := waitForServer(addr, 30*time.Second); err != nil {
			fmt.Printf("Service at %s failed to become ready: %v\n", addr, err)
			cleanupDockerCompose()
			os.Exit(1)
		}
	}

	// Allow MariaDB and Postfix brief warm-up time after their TCP sockets bind.
	time.Sleep(3 * time.Second)
	fmt.Println("All services are ready!")

	code := m.Run()
	cleanupDockerCompose()
	os.Exit(code)
}

//go:build integration

package integrationtests

import (
	"context"
	"testing"
	"time"

	"github.com/jsandas/cert-finder/scanner"
)

func TestPostfix_STARTTLS(t *testing.T) {
	ports := []string{postfixPort25, postfixPort587}

	for _, port := range ports {
		t.Run("port_"+port, func(t *testing.T) {
			s := scanner.NewScanner("127.0.0.1", port)
			if err := s.CheckHost(context.Background()); err != nil {
				t.Fatalf("CheckHost(127.0.0.1:%s) failed: %v", port, err)
			}

			assertValidEntityCert(t, s)
		})
	}
}

func TestMariaDB_STARTTLS(t *testing.T) {
	var (
		s       *scanner.Scanner
		lastErr error
	)

	const maxAttempts = 5

	backoff := 1 * time.Second

	// Retry to allow MariaDB engine initialization to complete after its port binds.
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		s = scanner.NewScanner("127.0.0.1", mariadbPort)
		if err := s.CheckHost(context.Background()); err == nil {
			lastErr = nil
			break
		} else {
			lastErr = err
		}

		if attempt < maxAttempts {
			time.Sleep(backoff)
			backoff *= 2
		}
	}

	if lastErr != nil {
		t.Fatalf("CheckHost(127.0.0.1:%s) failed after %d attempts: %v", mariadbPort, maxAttempts, lastErr)
	}

	assertValidEntityCert(t, s)
}

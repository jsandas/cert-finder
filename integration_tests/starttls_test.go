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
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var (
		s       *scanner.Scanner
		lastErr error
	)

	const maxAttempts = 5

	backoff := 1 * time.Second

	// Retry under an overall deadline in case MariaDB finishes initialization
	// or restarts right after the readiness greeting probe.
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		s = scanner.NewScanner("127.0.0.1", mariadbPort)
		s.Timeout = 5 * time.Second

		if err := s.CheckHost(ctx); err == nil {
			lastErr = nil
			break
		} else {
			lastErr = err
		}

		if attempt < maxAttempts {
			timer := time.NewTimer(backoff)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				t.Fatalf("CheckHost(127.0.0.1:%s) timed out after %d attempts: %v (last error: %v)",
					mariadbPort, attempt, ctx.Err(), lastErr)
			}

			backoff *= 2
		}
	}

	if lastErr != nil {
		t.Fatalf("CheckHost(127.0.0.1:%s) failed after %d attempts: %v", mariadbPort, maxAttempts, lastErr)
	}

	assertValidEntityCert(t, s)
}

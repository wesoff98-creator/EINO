package mockgw

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// The demo project is a tiny Go module with a real bug: a retry loop that
// sleeps through its backoff instead of watching the context. The mock model
// reads the file, edits it, and runs the test, so every screenshot shows real
// tool output from a real compile.

const demoClient = `package retry

import (
	"context"
	"errors"
	"time"
)

// Client retries an operation with a linear backoff.
type Client struct {
	Attempts int
	Base     time.Duration
}

// ErrUnavailable is what the fake upstream returns.
var ErrUnavailable = errors.New("upstream unavailable")

// Do runs fn until it succeeds or the attempts run out.
func (c *Client) Do(ctx context.Context, fn func(context.Context) error) error {
	var err error
	for attempt := 0; attempt < c.Attempts; attempt++ {
		if err = fn(ctx); err == nil {
			return nil
		}
		time.Sleep(c.Base * time.Duration(attempt+1))
	}
	return err
}
`

const demoTest = `package retry

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRetrySucceedsAfterTwoAttempts(t *testing.T) {
	c := &Client{Attempts: 3, Base: time.Millisecond}
	calls := 0
	err := c.Do(context.Background(), func(ctx context.Context) error {
		calls++
		if calls < 2 {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		t.Fatalf("want success, got %v", err)
	}
	if calls != 2 {
		t.Fatalf("want 2 calls, got %d", calls)
	}
}

func TestRetryStopsOnCancel(t *testing.T) {
	c := &Client{Attempts: 5, Base: 2 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	err := c.Do(ctx, func(ctx context.Context) error { return ErrUnavailable })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want DeadlineExceeded, got %v", err)
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("retry ignored the cancelled context: took %s", took)
	}
}
`

const demoMod = "module demo/api\n\ngo 1.21\n"

const oldSleep = `		time.Sleep(c.Base * time.Duration(attempt+1))`

const newSleep = `		timer := time.NewTimer(c.Base * time.Duration(attempt+1))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}`

// DemoFiles is the file tree `eino demo` writes.
func DemoFiles() map[string]string {
	return map[string]string{
		"go.mod":                        demoMod,
		"internal/retry/client.go":      demoClient,
		"internal/retry/client_test.go": demoTest,
	}
}

// EditArgsJSON is the edit_file call the mock model makes.
func EditArgsJSON() string {
	b, _ := json.Marshal(map[string]string{
		"path":       "internal/retry/client.go",
		"old_string": oldSleep,
		"new_string": newSleep,
	})
	return string(b)
}

// FinalText is the closing message the mock model streams.
const FinalText = "Fixed. `Do` now waits on the context instead of sleeping through the backoff, so a cancelled run returns `ctx.Err()` on the next tick.\n\n" +
	"**What changed**\n\n" +
	"- `internal/retry/client.go` — the backoff wait is a `select` on `ctx.Done()` and a timer.\n" +
	"- `TestRetryStopsOnCancel` now returns in ~100ms instead of waiting out the 2s sleep.\n\n" +
	"`ok  demo/api/internal/retry  0.31s`\n\n" +
	"The retry loop keeps its attempt count and linear base delay; only the wait is interruptible now. " +
	"If you want jitter or a cap on the backoff, say so and I'll add it."

// WriteDemo writes the demo project to dir.
func WriteDemo(dir string) error {
	for name, body := range DemoFiles() {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			return err
		}
	}
	return nil
}

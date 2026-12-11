package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrStall is the distinct outcome for a model turn that goes quiet: the
// request was accepted and then nothing arrived for the stall window. It is not
// a slow page, not a refusal and not a model choosing to stop, and a run that
// ends this way has to say so. Two silent stalls at about 200 seconds each were
// previously indistinguishable from a page that was never tested.
var ErrStall = errors.New("the model sent no tokens")

// StallWindow is how long a stream may be silent before it counts as a stall.
// A test shortens it; a run can lengthen it with EINO_STALL_SECONDS, because a
// slow model on a CPU box can spend more than a minute on the first token of a
// long prompt, and calling that a stall would score a page nobody asked about.
// Silence is what this measures, not total duration.
var StallWindow = 60 * time.Second

func init() {
	if v := strings.TrimSpace(os.Getenv("EINO_STALL_SECONDS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			StallWindow = time.Duration(n) * time.Second
		}
	}
}

// stallWatch cancels a request when its stream goes quiet for too long.
type stallWatch struct {
	mu    sync.Mutex
	d     time.Duration
	timer *time.Timer
	fired bool
}

func newStallWatch(d time.Duration, cancel context.CancelFunc) *stallWatch {
	if d <= 0 {
		d = StallWindow
	}
	w := &stallWatch{d: d}
	w.timer = time.AfterFunc(d, func() {
		w.mu.Lock()
		w.fired = true
		w.mu.Unlock()
		cancel()
	})
	return w
}

// touch re-arms the timer: a byte arrived, so the stream is alive.
func (w *stallWatch) touch() {
	if w == nil {
		return
	}
	w.mu.Lock()
	fired := w.fired
	w.mu.Unlock()
	if fired {
		return
	}
	w.timer.Reset(w.d)
}

// stop disarms the timer.
func (w *stallWatch) stop() {
	if w == nil {
		return
	}
	w.timer.Stop()
}

// stalled reports whether the window elapsed without a byte.
func (w *stallWatch) stalled() bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.fired
}

// watchedBody is the response body with the watchdog on it.
type watchedBody struct {
	io.ReadCloser
	w *stallWatch
}

func (b *watchedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.w.touch()
	}
	return n, err
}

// err is what a caller sees when the watchdog fired.
func (w *stallWatch) err() error {
	if !w.stalled() {
		return nil
	}
	return fmt.Errorf("%w for %s", ErrStall, w.d)
}

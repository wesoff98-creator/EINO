package gateway

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A stream that accepts the request and then sends nothing must come back as a
// stall, not as an empty answer: the difference is whether the run says the
// model was silent or the page was never tested.
func TestASilentStreamIsAStallAndNotAnEmptyAnswer(t *testing.T) {
	old := StallWindow
	StallWindow = 300 * time.Millisecond
	defer func() { StallWindow = old }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		time.Sleep(2 * time.Second)
	}))
	defer srv.Close()

	c := newTestClient(srv.URL)
	_, err := c.ChatStream(context.Background(), ChatRequest{Messages: []Message{{Role: "user", Content: "hi"}}}, func(StreamEvent) error { return nil })
	if err == nil {
		t.Fatal("a silent stream must return an error, not a clean empty turn")
	}
	if !errors.Is(err, ErrStall) {
		t.Fatalf("error = %v, want ErrStall", err)
	}
}

// A stream that keeps sending must not be cut: the watchdog is on silence, not
// on duration.
func TestASlowButLivingStreamIsNotCut(t *testing.T) {
	old := StallWindow
	StallWindow = 300 * time.Millisecond
	defer func() { StallWindow = old }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		f, _ := w.(http.Flusher)
		for i := 0; i < 6; i++ {
			w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"x\"}}]}\n\n"))
			if f != nil {
				f.Flush()
			}
			time.Sleep(120 * time.Millisecond)
		}
		w.Write([]byte("data: [DONE]\n\n"))
	}))
	defer srv.Close()

	c := newTestClient(srv.URL)
	got := ""
	_, err := c.ChatStream(context.Background(), ChatRequest{Messages: []Message{{Role: "user", Content: "hi"}}}, func(ev StreamEvent) error {
		got += ev.Content
		return nil
	})
	if err != nil {
		t.Fatalf("a living stream must not be cut: %v", err)
	}
	if got != "xxxxxx" {
		t.Fatalf("content = %q", got)
	}
}

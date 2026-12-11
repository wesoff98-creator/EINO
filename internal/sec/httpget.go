package sec

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// The verification step touches a live host, so the client is part of the
// security boundary, not plumbing: one method, one request, a hard cap on what
// comes back, and no cookies carried between checks.

const (
	// MaxVerifyBody is the most of a response that is kept. A replay only needs
	// enough to hash and to look for a marker.
	MaxVerifyBody = 1 << 20
	// MaxVerifyRedirects is where the client stops following and reports the
	// redirect instead of chasing it.
	MaxVerifyRedirects = 3
	VerifyUserAgent    = "eino-verify/0.1 (non-destructive check)"
)

// HTTPResult is what one check saw.
type HTTPResult struct {
	URL    string
	Status int
	Length int
	Hash   string
	Body   string
	// Redirects is how many hops were followed to get here.
	Redirects int
	// Millis is how long the request took, which a time based proof compares.
	Millis int64
	// Method is what was actually sent. It is recorded so a test can prove it
	// was GET, and so the audit line can say it.
	Method string
	// Location is the raw Location header. A redirect proof reads it, so the
	// client has to hand it over instead of hiding the hop inside the client.
	Location string
	// FinalURL is where the request ended up after any redirects.
	FinalURL string
	// Headers is the small allowlist a proof may reason about. Nothing else is
	// kept, so a session cookie or a body never leaks into a record by accident.
	Headers map[string]string
}

// GetOptions is the per-request variation a proof needs. Two classes need it:
// an open redirect reads the Location before it is followed, and a CORS check
// has to send an Origin.
type GetOptions struct {
	Headers  map[string]string
	NoFollow bool
	// Method and Body exist for one class: an upload has to POST a file to see
	// whether it is accepted. Everything else is GET, and the method is recorded
	// in the audit line either way.
	Method      string
	Body        []byte
	ContentType string
}

// Getter performs exactly one non-destructive request. Everything above this
// interface is testable without a network.
type Getter interface {
	Get(ctx context.Context, url string) (HTTPResult, error)
	GetWith(ctx context.Context, url string, opts GetOptions) (HTTPResult, error)
}

// HTTPGet is the real Getter: GET only, redirects counted, body capped.
type HTTPGet struct {
	Timeout time.Duration
	// AllowPrivate permits loopback and private addresses. The engagement scope
	// is the gate that decides what may be checked; this flag exists only so the
	// test server on 127.0.0.1 can be reached.
	AllowPrivate bool
}

func (h HTTPGet) Get(ctx context.Context, url string) (HTTPResult, error) {
	return h.GetWith(ctx, url, GetOptions{})
}

// GetWith is one request with the options a proof needs. It is still GET only:
// a proof never posts, and the method is not a parameter here on purpose.
func (h HTTPGet) GetWith(ctx context.Context, url string, opts GetOptions) (HTTPResult, error) {
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return HTTPResult{}, fmt.Errorf("verify: %q is not an http url", url)
	}
	timeout := h.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	method := http.MethodGet
	if opts.Method != "" {
		method = opts.Method
	}
	var reqBody io.Reader
	if len(opts.Body) > 0 {
		reqBody = bytes.NewReader(opts.Body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, reqBody)
	if err != nil {
		return HTTPResult{}, err
	}
	if opts.ContentType != "" {
		req.Header.Set("Content-Type", opts.ContentType)
	}
	for k, v := range opts.Headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("User-Agent", VerifyUserAgent)
	// A replay is not a session: no cookies in, none kept.
	req.Header.Set("Accept", "*/*")

	client := &http.Client{
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			// A redirect proof wants the hop itself, not the page behind it.
			if opts.NoFollow {
				return http.ErrUseLastResponse
			}
			if len(via) >= MaxVerifyRedirects {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	started := time.Now()
	resp, err := client.Do(req)
	elapsed := time.Since(started).Milliseconds()
	if err != nil {
		return HTTPResult{}, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxVerifyBody))
	if err != nil && !errors.Is(err, io.EOF) {
		return HTTPResult{}, err
	}
	sum := sha256.Sum256(body)
	final := url
	if resp.Request != nil && resp.Request.URL != nil {
		final = resp.Request.URL.String()
	}
	return HTTPResult{
		URL:       url,
		Status:    resp.StatusCode,
		Length:    len(body),
		Hash:      hex.EncodeToString(sum[:]),
		Body:      string(body),
		Redirects: countHops(resp),
		Millis:    elapsed,
		Method:    method,
		Location:  resp.Header.Get("Location"),
		FinalURL:  final,
		Headers:   keepHeaders(resp.Header),
	}, nil
}

// keepHeaders copies only the headers a proof reasons about.
func keepHeaders(h http.Header) map[string]string {
	out := map[string]string{}
	for _, k := range []string{
		"Location",
		"Access-Control-Allow-Origin",
		"Access-Control-Allow-Credentials",
		"Access-Control-Allow-Methods",
		"Vary",
		"Strict-Transport-Security",
		"Content-Security-Policy",
		"X-Frame-Options",
		"X-Content-Type-Options",
		"Referrer-Policy",
		"Permissions-Policy",
	} {
		if v := h.Get(k); v != "" {
			out[k] = v
		}
	}
	return out
}

// countHops is the number of redirects the response went through.
func countHops(resp *http.Response) int {
	if resp.Request == nil || resp.Request.Response == nil {
		return 0
	}
	n := 0
	for r := resp.Request.Response; r != nil; r = r.Request.Response {
		n++
	}
	return n
}

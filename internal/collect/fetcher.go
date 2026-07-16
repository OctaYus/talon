package collect

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const defaultUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
	"(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 talon"

// Fetcher performs bounded, rate-limited, retrying HTTP GETs.
type Fetcher struct {
	client   *http.Client
	sem      chan struct{}
	timeout  time.Duration
	retries  int
	perHost  float64 // requests/sec per host
	maxBytes int64

	mu       sync.Mutex
	limiters map[string]*rate.Limiter
}

// FetcherConfig configures a Fetcher.
type FetcherConfig struct {
	Concurrency int
	Timeout     time.Duration
	Retries     int
	RatePerHost float64
	MaxBytes    int64
}

// NewFetcher builds a Fetcher with a shared connection pool.
func NewFetcher(cfg FetcherConfig) *Fetcher {
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 25
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = 25 << 20 // 25 MB cap per file
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		MaxIdleConns:          200,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
	}
	return &Fetcher{
		client: &http.Client{
			Transport: transport,
			// Follow redirects (default), but bound overall via ctx timeout.
		},
		sem:      make(chan struct{}, cfg.Concurrency),
		timeout:  cfg.Timeout,
		retries:  cfg.Retries,
		perHost:  cfg.RatePerHost,
		maxBytes: cfg.MaxBytes,
		limiters: map[string]*rate.Limiter{},
	}
}

// Result is a fetched resource.
type Result struct {
	URL         string
	FinalURL    string
	Body        string
	ContentType string
	Status      int
}

func (f *Fetcher) limiter(host string) *rate.Limiter {
	f.mu.Lock()
	defer f.mu.Unlock()
	l, ok := f.limiters[host]
	if !ok {
		r := rate.Limit(f.perHost)
		if f.perHost <= 0 {
			r = rate.Inf
		}
		l = rate.NewLimiter(r, 1)
		f.limiters[host] = l
	}
	return l
}

// Get fetches u, honoring context cancellation, the per-host rate limit, the
// global concurrency bound, and a retry-with-backoff policy.
func (f *Fetcher) Get(ctx context.Context, u string) (*Result, error) {
	host := hostOf(u)
	if err := f.limiter(host).Wait(ctx); err != nil {
		return nil, err
	}

	select {
	case f.sem <- struct{}{}:
		defer func() { <-f.sem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	var lastErr error
	backoff := 400 * time.Millisecond
	for attempt := 0; attempt <= f.retries; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if attempt > 0 {
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			backoff *= 2
		}
		res, retryable, err := f.do(ctx, u)
		if err == nil {
			return res, nil
		}
		lastErr = err
		if !retryable {
			return nil, err
		}
	}
	return nil, lastErr
}

func (f *Fetcher) do(ctx context.Context, u string) (*Result, bool, error) {
	reqCtx := ctx
	var cancel context.CancelFunc
	if f.timeout > 0 {
		reqCtx, cancel = context.WithTimeout(ctx, f.timeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u, nil)
	if err != nil {
		return nil, false, err // malformed URL: not retryable
	}
	req.Header.Set("User-Agent", defaultUA)
	req.Header.Set("Accept", "*/*")

	resp, err := f.client.Do(req)
	if err != nil {
		// Context cancellation from the parent is fatal; other errors retry.
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, false, ctx.Err()
		}
		return nil, true, err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 500 || resp.StatusCode == 429 {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return nil, true, &httpError{resp.StatusCode, u}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, f.maxBytes))
	if err != nil {
		return nil, true, err
	}
	return &Result{
		URL:         u,
		FinalURL:    resp.Request.URL.String(),
		Body:        string(body),
		ContentType: resp.Header.Get("Content-Type"),
		Status:      resp.StatusCode,
	}, false, nil
}

type httpError struct {
	code int
	url  string
}

func (e *httpError) Error() string { return http.StatusText(e.code) }

func hostOf(u string) string {
	parsed, err := url.Parse(u)
	if err != nil {
		return u
	}
	return parsed.Host
}

package observability

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/net/netutil"
)

// StartMetrics binds a distinct administrative listener, never a tenant or
// platform route. Only a separate opaque scrape secret authorizes access.
func (r *Runtime) StartMetrics(forbiddenSecrets ...string) (<-chan error, func(context.Context) error, error) {
	if !r.cfg.Enabled || !r.cfg.MetricsEnabled {
		return nil, func(context.Context) error { return nil }, nil
	}
	token, err := readScrapeToken(r.cfg.MetricsTokenFile)
	if err != nil {
		return nil, nil, err
	}
	for _, secret := range forbiddenSecrets {
		if secret != "" && subtle.ConstantTimeCompare([]byte(token), []byte(secret)) == 1 {
			return nil, nil, errors.New("metrics must use a distinct scrape credential")
		}
	}
	expected := sha256.Sum256([]byte(token))
	protected := r.metricsHandler(expected)
	listener, err := net.Listen("tcp", r.cfg.MetricsAddr)
	if err != nil {
		return nil, nil, errors.New("metrics listener unavailable")
	}
	server := &http.Server{Handler: protected, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 4096, ErrorLog: log.New(io.Discard, "", 0)}
	done := make(chan error, 1)
	go func() {
		e := server.Serve(netutil.LimitListener(listener, 32))
		if errors.Is(e, http.ErrServerClosed) {
			e = nil
		}
		if e != nil {
			e = errors.New("metrics listener failed")
		}
		done <- e
	}()
	stop := func(ctx context.Context) error {
		if e := server.Shutdown(ctx); e != nil {
			_ = server.Close()
			return errors.New("metrics shutdown timed out")
		}
		return nil
	}
	return done, stop, nil
}
func (r *Runtime) metricsHandler(expected [32]byte) http.Handler {
	handler := promhttp.HandlerFor(r.registry, promhttp.HandlerOpts{MaxRequestsInFlight: 2, Timeout: 5 * time.Second, EnableOpenMetrics: false})
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if q.URL.Path != "/metrics" {
			http.NotFound(w, q)
			return
		}
		headers := q.Header.Values("Authorization")
		valid := false
		if len(headers) == 1 && len(headers[0]) <= 512 {
			parts := strings.Fields(headers[0])
			if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
				actual := sha256.Sum256([]byte(parts[1]))
				valid = subtle.ConstantTimeCompare(actual[:], expected[:]) == 1
			}
		}
		if !valid {
			w.Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(401)
			_, _ = io.WriteString(w, `{"error":{"code":"unauthorized","message":"Invalid or missing authentication"}}`)
			return
		}
		if q.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			w.WriteHeader(405)
			return
		}
		if q.URL.RawQuery != "" {
			w.WriteHeader(400)
			return
		}
		handler.ServeHTTP(w, q)
	})
}

func readScrapeToken(path string) (string, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0022 != 0 {
		return "", errors.New("metrics credential must be a regular read-only/private file")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", errors.New("metrics credential file unavailable")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !os.SameFile(before, info) || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return "", errors.New("metrics credential must be a regular file without group or world write permission")
	}
	data, err := io.ReadAll(io.LimitReader(f, 1025))
	if err != nil || len(data) > 1024 {
		return "", errors.New("metrics credential file invalid")
	}
	token := strings.TrimSpace(string(data))
	if len(token) < 32 || len(token) > 256 || strings.Contains(strings.ToUpper(token), "REPLACE") {
		return "", errors.New("metrics credential must contain 32 to 256 non-placeholder ASCII characters")
	}
	for _, b := range []byte(token) {
		if b < 33 || b > 126 {
			return "", errors.New("metrics credential contains invalid characters")
		}
	}
	return token, nil
}

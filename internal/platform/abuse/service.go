package abuse

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

var ErrLimited = errors.New("platform attempt budget exceeded")
var ErrUnavailable = errors.New("platform abuse protection unavailable")

type Beginner interface {
	Begin(context.Context) (pgx.Tx, error)
}
type Limiter struct {
	db  Beginner
	key []byte
}

func NewLimiter(db Beginner, key string) (*Limiter, error) {
	if db == nil || len(key) < 32 {
		return nil, ErrUnavailable
	}
	return &Limiter{db, []byte(key)}, nil
}
func (l *Limiter) digest(kind, value string) []byte {
	h := hmac.New(sha256.New, l.key)
	h.Write([]byte(kind + "\x00" + value))
	return h.Sum(nil)
}

// Consume commits budgets independently of authentication, including denials.
// Admission, bounded cleanup and a hard row ceiling serialize per schema/operation.
func (l *Limiter) Consume(ctx context.Context, operation, ip, email string) error {
	if operation != "platform_login" && operation != "platform_refresh" && operation != "invitation_proof" {
		return ErrUnavailable
	}
	address, err := netip.ParseAddr(ip)
	if err != nil {
		return ErrUnavailable
	}
	ip = address.Unmap().String()
	tx, err := l.db.Begin(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(current_schema()||':platform-abuse:'||$1,0))`, operation); err != nil {
		return ErrUnavailable
	}
	var now time.Time
	if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil {
		return ErrUnavailable
	}
	window := now.UTC().Truncate(time.Minute)
	if _, err := tx.Exec(ctx, `DELETE FROM platform_abuse_buckets WHERE ctid IN (SELECT ctid FROM platform_abuse_buckets WHERE operation=$1 AND expires_at<=clock_timestamp() LIMIT 1000)`, operation); err != nil {
		return ErrUnavailable
	}
	var count int
	if tx.QueryRow(ctx, `SELECT count(*) FROM platform_abuse_buckets WHERE operation=$1`, operation).Scan(&count) != nil || count > 19997 {
		return ErrUnavailable
	}
	global, perIP := 120, 20
	if operation == "invitation_proof" {
		global, perIP = 120, 20
	}
	if operation == "platform_refresh" {
		global, perIP = 240, 60
	}
	levels := []struct {
		kind, value string
		limit       int
	}{{"global", "all", global}, {"ip", ip, perIP}}
	denied := false
	consume := func(kind, value string, limit int) error {
		var attempts int
		err := tx.QueryRow(ctx, `INSERT INTO platform_abuse_buckets(operation,kind,key_hash,window_start,attempts,expires_at) VALUES($1,$2,$3,$4,1,$5)
 ON CONFLICT(operation,kind,key_hash,window_start) DO UPDATE SET attempts=LEAST(platform_abuse_buckets.attempts+1,$6) RETURNING attempts`, operation, kind, l.digest(kind, value), window, window.Add(time.Hour), limit+1).Scan(&attempts)
		if err != nil {
			return ErrUnavailable
		}
		denied = attempts > limit
		return nil
	}
	for _, level := range levels {
		if err := consume(level.kind, level.value, level.limit); err != nil {
			return err
		}
		if denied {
			break
		}
	}
	if !denied && operation == "platform_login" {
		var normalized string
		if tx.QueryRow(ctx, `SELECT LOWER($1::text)`, strings.TrimSpace(email)).Scan(&normalized) != nil {
			return ErrUnavailable
		}
		if err := consume("account", normalized, 5); err != nil {
			return err
		}
	}
	if tx.Commit(ctx) != nil {
		return ErrUnavailable
	}
	if denied {
		return ErrLimited
	}
	return nil
}

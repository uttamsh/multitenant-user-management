package invitation

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/uttam/multitenant-user-management/internal/access"
	"github.com/uttam/multitenant-user-management/internal/identityproof"
	"github.com/uttam/multitenant-user-management/internal/invitationdelivery"
	"github.com/uttam/multitenant-user-management/internal/platform/audit"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
	"github.com/uttam/multitenant-user-management/internal/platform/policy"
	"golang.org/x/crypto/bcrypt"
)

type Service struct {
	logger   *slog.Logger
	repo     *Repository
	verifier *identityproof.Verifier
	delivery invitationdelivery.Adapter
	options  Options
	policy   *policy.Policy
}

func NewService(repo *Repository, adapter invitationdelivery.Adapter, opts Options) (*Service, error) {
	// No production verifier is installed. Manual delivery must never silently
	// acquire mailbox-provider assurance through a string or configuration flag.
	if repo == nil || adapter == nil || adapter.Kind() != "development" || !opts.DevelopmentProofs || (opts.Environment != "development" && opts.Environment != "test") || opts.InvitationTTL < time.Minute || opts.InvitationTTL > 7*24*time.Hour || opts.VerificationTTL < time.Minute || opts.VerificationTTL > 15*time.Minute {
		return nil, ErrUnavailable
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	verifier, err := identityproof.NewVerifier(repo.db)
	if err != nil {
		return nil, err
	}
	return &Service{logger: opts.Logger, repo: repo, verifier: verifier, delivery: adapter, options: opts, policy: policy.NewPolicy(repo.db)}, nil
}
func (s *Service) Ready() bool {
	return s != nil && s.delivery != nil && s.options.DevelopmentProofs && (s.options.Environment == "development" || s.options.Environment == "test")
}
func (s *Service) NewInvitation() (string, []byte, error) {
	if !s.Ready() {
		return "", nil, ErrUnavailable
	}
	return identityproof.Mint("ti1_")
}
func (s *Service) Inspect(ctx context.Context, raw string) (InspectResult, error) {
	digest, ok := identityproof.Digest("ti1_", raw)
	if !ok {
		return InspectResult{}, platformauth.ErrUnauthorized
	}
	tid, err := s.repo.route(ctx, digest)
	if err != nil {
		return InspectResult{}, err
	}
	var out InspectResult
	err = s.repo.transaction(ctx, func(tx pgx.Tx) error {
		v, err := lockInvitation(ctx, tx, tid, "", digest)
		if err != nil {
			return tokenError(err)
		}
		if err = eligible(ctx, tx, v); err != nil {
			return err
		}
		out = InspectResult{v.TenantName, v.TenantCode, mask(v.Recipient), v.ExpiresAt}
		return nil
	})
	if err != nil {
		return InspectResult{}, err
	}
	return out, nil
}
func (s *Service) RequestVerification(ctx context.Context, raw string) error {
	digest, ok := identityproof.Digest("ti1_", raw)
	if !ok {
		return platformauth.ErrUnauthorized
	}
	tid, err := s.repo.route(ctx, digest)
	if err != nil {
		return err
	}
	secret, hash, err := identityproof.Mint("tv1_")
	if err != nil {
		return err
	}
	var send func(context.Context)
	err = s.repo.transaction(ctx, func(tx pgx.Tx) error {
		v, err := lockInvitation(ctx, tx, tid, "", digest)
		if err != nil {
			return tokenError(err)
		}
		if err = eligible(ctx, tx, v); err != nil {
			return err
		}
		var now time.Time
		if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		// A per-invitation cooldown prevents unbounded challenge rows even when many
		// clients share a capability. Identity existence never changes the response.
		var recent bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM invitation_verifications WHERE invitation_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL AND created_at>clock_timestamp()-interval '1 minute')`, v.ID).Scan(&recent); err != nil {
			return err
		}
		if recent {
			return nil
		}
		var uid *string
		err = tx.QueryRow(ctx, `SELECT id::text FROM users WHERE LOWER(email)=LOWER($1)`, v.Recipient).Scan(&uid)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE invitation_verifications SET revoked_at=clock_timestamp() WHERE invitation_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL`, v.ID); err != nil {
			return err
		}
		expiry := now.Add(s.options.VerificationTTL)
		if v.ExpiresAt.Before(expiry) {
			expiry = v.ExpiresAt
		}
		var vid string
		if err = tx.QueryRow(ctx, `INSERT INTO invitation_verifications(invitation_id,recipient_email,expected_user_id,token_hash,verifier_kind,expires_at) VALUES($1,$2,$3,$4,'development',$5) RETURNING id::text`, v.ID, v.Recipient, uid, hash, expiry).Scan(&vid); err != nil {
			return err
		}
		send, err = s.queueTx(ctx, tx, v.ID, vid, v.Recipient, "mailbox_challenge", secret)
		if err != nil {
			return err
		}
		_, err = audit.AppendEventTx(ctx, tx, audit.Event{ActorKind: "anonymous", Action: "platform.invitation.verification.request", TargetType: "verification", TargetID: vid, TenantID: tid, Details: audit.Details{Source: "development_onboarding", RelatedID: v.ID}})
		return err
	})
	if err != nil {
		return err
	}
	s.afterCommit(ctx, send)
	return nil
}
func validPassword(p string) bool { return len(p) >= 12 && len(p) <= 72 }
func (s *Service) AcceptExisting(ctx context.Context, req AcceptExisting) error {
	a, ok := identityproof.Digest("ti1_", req.InvitationToken)
	b, proof := identityproof.Digest("tv1_", req.VerificationToken)
	if !ok || !proof {
		return platformauth.ErrUnauthorized
	}
	if len(req.Password) == 0 || len(req.Password) > 72 {
		return platformauth.ErrInvalid
	}
	email, err := s.preflight(ctx, a, b)
	if err != nil {
		return err
	}
	snapshot, verified, err := s.verifier.Verify(ctx, email, req.Password)
	req.Password = ""
	if err != nil {
		return err
	}
	if !verified {
		return platformauth.ErrUnauthorized
	}
	return s.accept(ctx, a, b, snapshot, "", "")
}
func (s *Service) AcceptNew(ctx context.Context, req AcceptNew) error {
	a, ok := identityproof.Digest("ti1_", req.InvitationToken)
	b, proof := identityproof.Digest("tv1_", req.VerificationToken)
	if !ok || !proof {
		return platformauth.ErrUnauthorized
	}
	req.FullName = strings.TrimSpace(req.FullName)
	if req.FullName == "" || !utf8.ValidString(req.FullName) || strings.ContainsRune(req.FullName, 0) || utf8.RuneCountInString(req.FullName) > 200 || !validPassword(req.Password) {
		return platformauth.ErrInvalid
	}
	if _, err := s.preflight(ctx, a, b); err != nil {
		return err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	req.Password = ""
	if err != nil {
		return err
	}
	return s.accept(ctx, a, b, identityproof.Snapshot{}, req.FullName, string(hash))
}
func (s *Service) preflight(ctx context.Context, a, b []byte) (string, error) {
	var email string
	err := s.repo.db.QueryRow(ctx, `SELECT i.recipient_email FROM tenant_invitations i JOIN invitation_verifications v ON v.invitation_id=i.id AND v.recipient_email=i.recipient_email WHERE i.token_hash=$1 AND v.token_hash=$2 AND i.revoked_at IS NULL AND i.accepted_at IS NULL AND i.expires_at>clock_timestamp() AND v.revoked_at IS NULL AND v.consumed_at IS NULL AND v.expires_at>clock_timestamp() AND v.verifier_kind='development'`, a, b).Scan(&email)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", platformauth.ErrUnauthorized
	}
	return email, err
}
func (s *Service) afterCommit(ctx context.Context, send func(context.Context)) {
	if send == nil {
		return
	}
	bounded, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	send(bounded)
}
func validTarget(tenantID, invitationID string) bool {
	return access.UUID(tenantID) && access.UUID(invitationID)
}

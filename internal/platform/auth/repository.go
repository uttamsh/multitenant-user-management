package auth

import (
	"context"
	"errors"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/uttam/multitenant-user-management/internal/platform/audit"
	"golang.org/x/crypto/bcrypt"
)

type Beginner interface {
	Begin(context.Context) (pgx.Tx, error)
}

type Repository struct{ db Beginner }

func NewRepository(db Beginner) *Repository { return &Repository{db: db} }

func persistenceError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "23505", "23503", "40001", "40P01":
			return ErrConflict
		case "23514", "22P02", "22001":
			return ErrInvalid
		}
	}
	return ErrPersistence // Never surface query, DSN, password hash or driver detail.
}

func validID(s string) bool {
	var id pgtype.UUID
	return len(s) == 36 && id.Scan(s) == nil && id.Valid && id.Bytes != [16]byte{}
}

func validUser(input CreateUser) bool {
	address, err := mail.ParseAddress(input.Email)
	cost, hashErr := bcrypt.Cost(input.PasswordHash)
	return err == nil && address.Address == input.Email && input.Email == strings.TrimSpace(input.Email) &&
		len(input.Email) <= 255 && utf8.ValidString(input.Email) && !strings.ContainsRune(input.Email, 0) &&
		input.DisplayName == strings.TrimSpace(input.DisplayName) && input.DisplayName != "" &&
		utf8.ValidString(input.DisplayName) && utf8.RuneCountInString(input.DisplayName) <= 200 &&
		!strings.ContainsRune(input.DisplayName, 0) && hashErr == nil && cost >= bcrypt.DefaultCost
}

// LockSecurityTx must be the first security lock in an operator transaction.
func LockSecurityTx(ctx context.Context, tx pgx.Tx) error {
	var revision int64
	return persistenceError(tx.QueryRow(ctx, `SELECT revision FROM platform_security_state WHERE id=1 FOR UPDATE`).Scan(&revision))
}

// OperatorTransaction is an explicit trusted-operator boundary, not HTTP auth.
// The transaction is never committed when the callback or its audit fails.
func (r *Repository) OperatorTransaction(ctx context.Context, operator audit.Operator, fn func(pgx.Tx) error) error {
	if !operator.Valid() || fn == nil {
		return ErrInvalid
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return persistenceError(err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	if err := LockSecurityTx(ctx, tx); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return persistenceError(tx.Commit(ctx))
}

const userColumns = `id::text,email,display_name,status,authentication_epoch,version,created_at,updated_at,suspended_at`

func scanUser(row pgx.Row) (User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Email, &u.DisplayName, &u.Status, &u.AuthenticationEpoch, &u.Version, &u.CreatedAt, &u.UpdatedAt, &u.SuspendedAt)
	return u, persistenceError(err)
}

// CreateUserTx stores a caller-computed bcrypt hash, never a plaintext password.
func CreateUserTx(ctx context.Context, tx pgx.Tx, input CreateUser, operator audit.Operator, correlationID string) (User, error) {
	if !validUser(input) || !operator.Valid() || !validID(correlationID) {
		return User{}, ErrInvalid
	}
	if err := LockSecurityTx(ctx, tx); err != nil {
		return User{}, err
	}
	u, err := scanUser(tx.QueryRow(ctx, `INSERT INTO platform_users(email,display_name,password_hash)
 VALUES(LOWER($1),$2,$3) RETURNING `+userColumns, input.Email, input.DisplayName, string(input.PasswordHash)))
	if err == nil {
		err = persistenceError(audit.AppendOperatorTx(ctx, tx, operator, correlationID, "platform.user.create", "platform_user", u.ID))
	}
	return u, err
}

func AssignRoleTx(ctx context.Context, tx pgx.Tx, userID, roleCode string, operator audit.Operator, correlationID string) error {
	if !validID(userID) || !validID(correlationID) || !operator.Valid() || (roleCode != "owner" && roleCode != "operator" && roleCode != "auditor") {
		return ErrInvalid
	}
	if err := LockSecurityTx(ctx, tx); err != nil {
		return err
	}
	var roleID string
	err := tx.QueryRow(ctx, `INSERT INTO platform_user_roles(platform_user_id,role_id)
 SELECT $1,id FROM platform_roles WHERE code=$2 AND active RETURNING role_id::text`, userID, roleCode).Scan(&roleID)
	if err != nil {
		return persistenceError(err)
	}
	return persistenceError(audit.AppendOperatorRoleTx(ctx, tx, operator, correlationID, "platform.user_role.assign", userID, roleID))
}

func anotherOwner(ctx context.Context, tx pgx.Tx, userID string) error {
	var remaining bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM platform_users u
 JOIN platform_user_roles ur ON ur.platform_user_id=u.id JOIN platform_roles r ON r.id=ur.role_id
 WHERE r.code='owner' AND r.active AND u.status='active' AND u.id<>$1)`, userID).Scan(&remaining)
	if err != nil {
		return persistenceError(err)
	}
	if !remaining {
		return ErrConflict
	}
	return nil
}

// RemoveRoleTx protects the final active owner under the operator security lock.
func RemoveRoleTx(ctx context.Context, tx pgx.Tx, userID, roleCode string, operator audit.Operator, correlationID string) error {
	if !validID(userID) || !validID(correlationID) || !operator.Valid() || (roleCode != "owner" && roleCode != "operator" && roleCode != "auditor") {
		return ErrInvalid
	}
	if err := LockSecurityTx(ctx, tx); err != nil {
		return err
	}
	if roleCode == "owner" {
		var active bool
		if err := tx.QueryRow(ctx, `SELECT status='active' FROM platform_users WHERE id=$1`, userID).Scan(&active); err != nil {
			return persistenceError(err)
		}
		if active {
			if err := anotherOwner(ctx, tx, userID); err != nil {
				return err
			}
		}
	}
	var roleID string
	err := tx.QueryRow(ctx, `DELETE FROM platform_user_roles ur USING platform_roles r
 WHERE ur.role_id=r.id AND ur.platform_user_id=$1 AND r.code=$2 RETURNING ur.role_id::text`, userID, roleCode).Scan(&roleID)
	if err != nil {
		return persistenceError(err)
	}
	return persistenceError(audit.AppendOperatorRoleTx(ctx, tx, operator, correlationID, "platform.user_role.remove", userID, roleID))
}

func SetStatusTx(ctx context.Context, tx pgx.Tx, userID, status string, expectedVersion int64, operator audit.Operator, correlationID string) (User, error) {
	if !validID(userID) || !validID(correlationID) || !operator.Valid() || expectedVersion < 1 || (status != "active" && status != "suspended") {
		return User{}, ErrInvalid
	}
	if err := LockSecurityTx(ctx, tx); err != nil {
		return User{}, err
	}
	var owns bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM platform_user_roles ur JOIN platform_roles r ON r.id=ur.role_id
 WHERE ur.platform_user_id=$1 AND r.code='owner' AND r.active)`, userID).Scan(&owns); err != nil {
		return User{}, persistenceError(err)
	}
	if status == "suspended" && owns {
		if err := anotherOwner(ctx, tx, userID); err != nil {
			return User{}, err
		}
	}
	u, err := scanUser(tx.QueryRow(ctx, `UPDATE platform_users SET status=$2::varchar,
 suspended_at=CASE WHEN $2::varchar='suspended' THEN clock_timestamp() ELSE NULL END,
 version=version+1,updated_at=clock_timestamp() WHERE id=$1 AND version=$3 RETURNING `+userColumns, userID, status, expectedVersion))
	if errors.Is(err, ErrNotFound) {
		return User{}, ErrConflict
	}
	if err == nil {
		err = persistenceError(audit.AppendOperatorTx(ctx, tx, operator, correlationID, "platform.user.status", "platform_user", userID))
	}
	return u, err
}

package auth

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/uttam/multitenant-user-management/internal/platform/audit"
	"golang.org/x/crypto/bcrypt"
)

type BootstrapRequest struct {
	Approved    bool
	Email       string
	DisplayName string
	Password    []byte `json:"-"`
	Operator    audit.Operator
}

// OperatorService coordinates trusted operator use cases over transaction-aware
// repository primitives. It is separate from future HTTP authentication services.
type OperatorService struct{ repository *Repository }

func NewOperatorService(repository *Repository) *OperatorService {
	return &OperatorService{repository: repository}
}

// Bootstrap is operator-only and initial-only. It is not password recovery.
func (s *OperatorService) Bootstrap(ctx context.Context, request BootstrapRequest) (User, error) {
	if !request.Approved || !request.Operator.Valid() || len(request.Password) < 12 || len(request.Password) > 72 {
		return User{}, ErrInvalid
	}
	hash, err := bcrypt.GenerateFromPassword(request.Password, bcrypt.DefaultCost)
	if err != nil {
		return User{}, ErrInvalid
	}
	defer clear(hash)
	input := CreateUser{Email: strings.TrimSpace(request.Email), DisplayName: strings.TrimSpace(request.DisplayName), PasswordHash: hash}
	if !validUser(input) {
		return User{}, ErrInvalid
	}
	var user User
	err = s.repository.OperatorTransaction(ctx, request.Operator, func(tx pgx.Tx) error {
		var initialized bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM platform_users)
 OR EXISTS(SELECT 1 FROM platform_audit_logs WHERE action='platform.bootstrap')`).Scan(&initialized); err != nil {
			return persistenceError(err)
		}
		if initialized {
			return ErrConflict
		}
		var correlationID string
		if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&correlationID); err != nil {
			return persistenceError(err)
		}
		var err error
		user, err = CreateUserTx(ctx, tx, input, request.Operator, correlationID)
		if err != nil {
			return err
		}
		if err := AssignRoleTx(ctx, tx, user.ID, "owner", request.Operator, correlationID); err != nil {
			return err
		}
		return persistenceError(audit.AppendOperatorTx(ctx, tx, request.Operator, correlationID, "platform.bootstrap", "platform_user", user.ID))
	})
	if err != nil {
		return User{}, err
	}
	return user, nil
}

// SetStatus is a trusted operator command. There is no platform HTTP route.
func (s *OperatorService) SetStatus(ctx context.Context, approved bool, userID, status string, expectedVersion int64, operator audit.Operator) (User, error) {
	if !approved || !validID(userID) || expectedVersion < 1 || (status != "active" && status != "suspended") {
		return User{}, ErrInvalid
	}
	var user User
	err := s.repository.OperatorTransaction(ctx, operator, func(tx pgx.Tx) error {
		var correlationID string
		if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&correlationID); err != nil {
			return persistenceError(err)
		}
		var err error
		user, err = SetStatusTx(ctx, tx, userID, status, expectedVersion, operator, correlationID)
		return err
	})
	if err != nil {
		return User{}, err
	}
	return user, nil
}

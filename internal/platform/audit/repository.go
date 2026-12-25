// Package audit persists platform events without manufacturing tenant actors.
package audit

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Operator identifies trusted CLI provenance, not a verified human identity.
type Operator struct{ Reference string }

func (o Operator) Valid() bool {
	return o.Reference == strings.TrimSpace(o.Reference) && len(o.Reference) > 0 &&
		len(o.Reference) <= 100 && utf8.ValidString(o.Reference) &&
		!strings.ContainsAny(o.Reference, "\x00\r\n\t")
}

// AppendOperatorTx requires the caller-owned mutation transaction. It deliberately
// has no arbitrary request-body/metadata argument or credential fields.
func AppendOperatorTx(ctx context.Context, tx pgx.Tx, operator Operator, correlationID, action, targetType, targetID string) error {
	return appendOperatorTx(ctx, tx, operator, correlationID, action, targetType, targetID, "")
}

// AppendOperatorRoleTx records the related role without accepting arbitrary metadata.
func AppendOperatorRoleTx(ctx context.Context, tx pgx.Tx, operator Operator, correlationID, action, userID, roleID string) error {
	var role pgtype.UUID
	if role.Scan(roleID) != nil || !role.Valid || role.Bytes == [16]byte{} {
		return errors.New("invalid platform audit relationship")
	}
	return appendOperatorTx(ctx, tx, operator, correlationID, action, "platform_user", userID, roleID)
}

func appendOperatorTx(ctx context.Context, tx pgx.Tx, operator Operator, correlationID, action, targetType, targetID, roleID string) error {
	var correlation, target pgtype.UUID
	if !operator.Valid() || correlation.Scan(correlationID) != nil || !correlation.Valid || correlation.Bytes == [16]byte{} ||
		target.Scan(targetID) != nil || !target.Valid || target.Bytes == [16]byte{} ||
		len(action) == 0 || len(action) > 100 || len(targetType) == 0 || len(targetType) > 100 {
		return errors.New("invalid platform audit event")
	}
	_, err := tx.Exec(ctx, `INSERT INTO platform_audit_logs
 (actor_kind,operator_ref,action,target_type,target_id,correlation_id,metadata)
 VALUES('operator',$1,$2,$3,$4,$5,CASE WHEN $6::text='' THEN '{}'::jsonb ELSE jsonb_build_object('role_id',$6::text) END)`, operator.Reference, action, targetType, targetID, correlationID, roleID)
	return err
}

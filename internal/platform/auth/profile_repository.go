package auth

import (
	"context"
	"github.com/jackc/pgx/v5"
)

type MeResponse struct {
	ID          string   `json:"id"`
	Email       string   `json:"email"`
	DisplayName string   `json:"display_name"`
	Permissions []string `json:"permissions"`
}

func (r *Repository) profile(ctx context.Context, id Identity) (MeResponse, error) {
	var result MeResponse
	result.Permissions = []string{}
	err := r.requestTransaction(ctx, func(tx pgx.Tx) error {
		if err := CheckIdentityTx(ctx, tx, id); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT id::text,email,display_name FROM platform_users WHERE id=$1`, id.PlatformUserID).Scan(&result.ID, &result.Email, &result.DisplayName); err != nil {
			return persistenceError(err)
		}
		rows, err := tx.Query(ctx, `SELECT DISTINCT p.resource||':'||p.action FROM platform_user_roles ur JOIN platform_roles r ON r.id=ur.role_id JOIN platform_role_permissions rp ON rp.role_id=r.id JOIN platform_permissions p ON p.id=rp.permission_id WHERE ur.platform_user_id=$1 AND r.active ORDER BY 1`, id.PlatformUserID)
		if err != nil {
			return persistenceError(err)
		}
		defer rows.Close()
		for rows.Next() {
			var key string
			if err := rows.Scan(&key); err != nil {
				return persistenceError(err)
			}
			result.Permissions = append(result.Permissions, key)
		}
		return persistenceError(rows.Err())
	})
	if err != nil {
		return MeResponse{}, err
	}
	return result, nil
}

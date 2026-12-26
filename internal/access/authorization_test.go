package access

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/uttam/multitenant-user-management/internal/auth"
)

type targetGuard struct {
	seen              bool
	id                auth.Identity
	target, operation string
}

func (p *targetGuard) Check(context.Context, auth.Identity, string) error { return nil }
func (p *targetGuard) CheckTargetTx(_ context.Context, _ pgx.Tx, id auth.Identity, target, operation string) error {
	p.seen = true
	p.id = id
	p.target = target
	p.operation = operation
	return auth.ErrForbidden
}
func TestBoundTargetAuthorizationCannotBeDropped(t *testing.T) {
	id := auth.Identity{UserID: "11111111-1111-4111-8111-111111111111", TenantID: "22222222-2222-4222-8222-222222222222", AuthEpoch: 1}
	p := &targetGuard{}
	ctx := Bind(context.Background(), p, "membership.update")
	err := CheckTarget(ctx, nil, id, id.UserID, "membership.activate")
	if !errors.Is(err, auth.ErrForbidden) || !p.seen || p.id != id || p.target != id.UserID || p.operation != "membership.activate" {
		t.Fatal("bound escalation guard lost identity/target/operation or denial")
	}
	if !errors.Is(Check(context.Background(), nil, id, "user.read"), auth.ErrForbidden) {
		t.Fatal("nil policy did not fail closed")
	}
	if !errors.Is(Check(context.Background(), p, auth.Identity{}, "user.read"), auth.ErrUnauthorized) {
		t.Fatal("missing identity reached policy")
	}
}

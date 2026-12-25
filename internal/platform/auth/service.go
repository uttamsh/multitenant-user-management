package auth

import (
	"context"
	"errors"
	"net/mail"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

type Service struct {
	repository *Repository
	tokens     *Tokens
	dummy      []byte
}

func NewService(r *Repository, tokens *Tokens) (*Service, error) {
	if r == nil || tokens == nil {
		return nil, ErrInvalid
	}
	secret, err := randomSecret()
	if err != nil {
		return nil, ErrPersistence
	}
	dummy, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.DefaultCost)
	if err != nil {
		return nil, ErrPersistence
	}
	return &Service{r, tokens, dummy}, nil
}
func validLogin(email, password string) bool {
	a, err := mail.ParseAddress(email)
	return err == nil && a.Address == email && utf8.ValidString(email) && len(email) <= 255 && !strings.ContainsRune(email, 0) && len(password) > 0 && len(password) <= 72
}
func (s *Service) Login(ctx context.Context, email, password string) (TokenPair, error) {
	email = strings.TrimSpace(email)
	if !validLogin(email, password) {
		return TokenPair{}, ErrInvalid
	}
	userID, hash, err := s.repository.credentials(ctx, email)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return TokenPair{}, err
	}
	candidate := []byte(hash)
	if err != nil {
		candidate = s.dummy
	}
	if bcrypt.CompareHashAndPassword(candidate, []byte(password)) != nil || err != nil {
		s.repository.failureAudit(ctx)
		return TokenPair{}, ErrUnauthorized
	}
	pair, err := s.repository.createLoginSession(ctx, userID, hash, s.tokens.config.SessionTTL, s.tokens.issue)
	if errors.Is(err, ErrUnauthorized) {
		s.repository.failureAudit(ctx)
	}
	return pair, err
}
func (s *Service) Refresh(ctx context.Context, raw string) (TokenPair, error) {
	if !validPlatformRefresh(raw) {
		return TokenPair{}, ErrUnauthorized
	}
	return s.repository.rotateOrLogout(ctx, HashRefresh(raw), false, s.tokens.issue)
}
func (s *Service) Logout(ctx context.Context, raw string) error {
	if !validPlatformRefresh(raw) {
		return ErrUnauthorized
	}
	_, err := s.repository.rotateOrLogout(ctx, HashRefresh(raw), true, s.tokens.issue)
	return err
}

func (s *Service) Me(ctx context.Context, id Identity) (MeResponse, error) {
	return s.repository.profile(ctx, id)
}

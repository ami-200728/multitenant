package service

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
	"multitenant/internal/domain"
	"multitenant/internal/repository"
)

type Store interface {
	CreateTenant(context.Context, string, string, string, string, string) (domain.Tenant, error)
	UpdateTenant(context.Context, string, string, string, string, string) (domain.Tenant, error)
	GetTenant(context.Context, string) (domain.Tenant, error)
	Authenticate(context.Context, string, string) (string, string, string, error)
	StoreRefreshToken(context.Context, string, domain.Principal, time.Time) error
	ConsumeRefreshToken(context.Context, string) (domain.Principal, error)
	RecordLogin(context.Context, domain.Principal) error
	ListUsers(context.Context, string, string, int, int) (domain.UserPage, error)
	CreateUser(context.Context, domain.Principal, string, string, string) (domain.User, error)
	UpdateUser(context.Context, domain.Principal, string, string, string) (domain.User, error)
	DeleteUser(context.Context, domain.Principal, string) error
	ListRoles(context.Context, string) ([]domain.Role, error)
	CreateRole(context.Context, domain.Principal, string, string) (domain.Role, error)
	AssignRole(context.Context, domain.Principal, string, string) error
	UnassignRole(context.Context, domain.Principal, string, string) error
	ListPermissions(context.Context) ([]domain.Permission, error)
	GrantPermission(context.Context, domain.Principal, string, domain.Permission) error
	RevokePermission(context.Context, domain.Principal, string, domain.Permission) error
	HasPermission(context.Context, domain.Principal, domain.Permission) (bool, error)
	AuditLogs(context.Context, string, int) ([]map[string]any, error)
	IsActive(context.Context, domain.Principal) (bool, error)
}

type Config struct {
	JWTSecret       []byte
	AccessTokenTTL  time.Duration
	RefreshTokenTTL time.Duration
}

type Service struct {
	store    Store
	config   Config
	cacheMu  sync.Mutex
	cache    map[string]cachedPermission
	prunedAt time.Time
}

type cachedPermission struct {
	allowed   bool
	expiresAt time.Time
}

type TokenPair struct {
	AccessToken      string    `json:"access_token"`
	RefreshToken     string    `json:"refresh_token"`
	TokenType        string    `json:"token_type"`
	ExpiresIn        int64     `json:"expires_in"`
	RefreshExpiresAt time.Time `json:"refresh_expires_at"`
}

type accessClaims struct {
	TenantID string `json:"tid"`
	jwt.RegisteredClaims
}

func New(store Store, config Config) *Service {
	return &Service{store: store, config: config, cache: make(map[string]cachedPermission)}
}

func (s *Service) CreateTenant(ctx context.Context, name, code, ownerEmail, password, ownerName string) (domain.Tenant, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return domain.Tenant{}, fmt.Errorf("hash owner password: %w", err)
	}
	return s.store.CreateTenant(ctx, name, code, ownerEmail, string(hash), ownerName)
}

func (s *Service) UpdateTenant(ctx context.Context, principal domain.Principal, name, code, status string) (domain.Tenant, error) {
	tenant, err := s.store.UpdateTenant(ctx, principal.TenantID, name, code, status, principal.UserID)
	if err != nil {
		return domain.Tenant{}, err
	}
	s.invalidateTenant(principal.TenantID)
	return tenant, nil
}

func (s *Service) GetTenant(ctx context.Context, tenantID string) (domain.Tenant, error) {
	return s.store.GetTenant(ctx, tenantID)
}

func (s *Service) Login(ctx context.Context, email, password, tenantCode string) (TokenPair, error) {
	userID, hash, tenantID, err := s.store.Authenticate(ctx, email, tenantCode)
	if err != nil {
		return TokenPair{}, err
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		return TokenPair{}, repository.ErrUnauthenticated
	}
	principal := domain.Principal{UserID: userID, TenantID: tenantID}
	if err := s.store.RecordLogin(ctx, principal); err != nil {
		return TokenPair{}, fmt.Errorf("record login: %w", err)
	}
	return s.issuePair(ctx, principal)
}

func (s *Service) Refresh(ctx context.Context, refreshToken string) (TokenPair, error) {
	principal, err := s.store.ConsumeRefreshToken(ctx, refreshToken)
	if err != nil {
		return TokenPair{}, err
	}
	return s.issuePair(ctx, principal)
}

func (s *Service) ParseAccessToken(token string) (domain.Principal, error) {
	claims := &accessClaims{}
	parsed, err := jwt.ParseWithClaims(token, claims, func(token *jwt.Token) (any, error) {
		if token.Method.Alg() != jwt.SigningMethodHS256.Alg() {
			return nil, errors.New("unexpected signing method")
		}
		return s.config.JWTSecret, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithIssuer("multitenant-user-management"))
	if err != nil || !parsed.Valid || claims.Subject == "" || claims.TenantID == "" || claims.ExpiresAt == nil {
		return domain.Principal{}, repository.ErrUnauthenticated
	}
	return domain.Principal{UserID: claims.Subject, TenantID: claims.TenantID}, nil
}

func (s *Service) IsActive(ctx context.Context, principal domain.Principal) (bool, error) {
	return s.store.IsActive(ctx, principal)
}

func (s *Service) HasPermission(ctx context.Context, principal domain.Principal, permission domain.Permission) (bool, error) {
	key := principal.TenantID + ":" + principal.UserID + ":" + permission.Resource + ":" + permission.Action
	now := time.Now()
	s.cacheMu.Lock()
	if cached, ok := s.cache[key]; ok && now.Before(cached.expiresAt) {
		s.cacheMu.Unlock()
		return cached.allowed, nil
	}
	if now.After(s.prunedAt) {
		for k, value := range s.cache {
			if now.After(value.expiresAt) {
				delete(s.cache, k)
			}
		}
		s.prunedAt = now.Add(time.Minute)
	}
	s.cacheMu.Unlock()

	allowed, err := s.store.HasPermission(ctx, principal, permission)
	if err != nil {
		return false, err
	}
	s.cacheMu.Lock()
	if _, exists := s.cache[key]; !exists && len(s.cache) >= 10000 {
		for cachedKey := range s.cache {
			delete(s.cache, cachedKey)
			break
		}
	}
	s.cache[key] = cachedPermission{allowed: allowed, expiresAt: now.Add(15 * time.Second)}
	s.cacheMu.Unlock()
	return allowed, nil
}

func (s *Service) ListUsers(ctx context.Context, tenantID, filter string, limit, offset int) (domain.UserPage, error) {
	return s.store.ListUsers(ctx, tenantID, filter, limit, offset)
}

func (s *Service) CreateUser(ctx context.Context, principal domain.Principal, email, password, displayName string) (domain.User, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return domain.User{}, fmt.Errorf("hash user password: %w", err)
	}
	user, err := s.store.CreateUser(ctx, principal, email, string(hash), displayName)
	if err == nil {
		s.invalidateTenant(principal.TenantID)
	}
	return user, err
}

func (s *Service) UpdateUser(ctx context.Context, principal domain.Principal, id, displayName, status string) (domain.User, error) {
	user, err := s.store.UpdateUser(ctx, principal, id, displayName, status)
	if err == nil {
		s.invalidateTenant(principal.TenantID)
	}
	return user, err
}

func (s *Service) DeleteUser(ctx context.Context, principal domain.Principal, id string) error {
	err := s.store.DeleteUser(ctx, principal, id)
	if err == nil {
		s.invalidateTenant(principal.TenantID)
	}
	return err
}

func (s *Service) ListRoles(ctx context.Context, tenantID string) ([]domain.Role, error) {
	return s.store.ListRoles(ctx, tenantID)
}

func (s *Service) CreateRole(ctx context.Context, principal domain.Principal, name, description string) (domain.Role, error) {
	return s.store.CreateRole(ctx, principal, name, description)
}

func (s *Service) AssignRole(ctx context.Context, principal domain.Principal, userID, roleID string) error {
	if err := s.store.AssignRole(ctx, principal, userID, roleID); err != nil {
		return err
	}
	s.invalidateTenant(principal.TenantID)
	return nil
}

func (s *Service) UnassignRole(ctx context.Context, principal domain.Principal, userID, roleID string) error {
	if err := s.store.UnassignRole(ctx, principal, userID, roleID); err != nil {
		return err
	}
	s.invalidateTenant(principal.TenantID)
	return nil
}

func (s *Service) ListPermissions(ctx context.Context) ([]domain.Permission, error) {
	return s.store.ListPermissions(ctx)
}

func (s *Service) GrantPermission(ctx context.Context, principal domain.Principal, roleID string, permission domain.Permission) error {
	if err := s.store.GrantPermission(ctx, principal, roleID, permission); err != nil {
		return err
	}
	s.invalidateTenant(principal.TenantID)
	return nil
}

func (s *Service) RevokePermission(ctx context.Context, principal domain.Principal, roleID string, permission domain.Permission) error {
	if err := s.store.RevokePermission(ctx, principal, roleID, permission); err != nil {
		return err
	}
	s.invalidateTenant(principal.TenantID)
	return nil
}

func (s *Service) AuditLogs(ctx context.Context, tenantID string, limit int) ([]map[string]any, error) {
	return s.store.AuditLogs(ctx, tenantID, limit)
}

func (s *Service) issuePair(ctx context.Context, principal domain.Principal) (TokenPair, error) {
	now := time.Now()
	expiresAt := now.Add(s.config.AccessTokenTTL)
	claims := accessClaims{
		TenantID: principal.TenantID,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: "multitenant-user-management", Subject: principal.UserID,
			IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
	}
	access, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(s.config.JWTSecret)
	if err != nil {
		return TokenPair{}, fmt.Errorf("sign access token: %w", err)
	}
	var random [32]byte
	if _, err = rand.Read(random[:]); err != nil {
		return TokenPair{}, fmt.Errorf("generate refresh token: %w", err)
	}
	refresh := base64.RawURLEncoding.EncodeToString(random[:])
	refreshExpiresAt := now.Add(s.config.RefreshTokenTTL)
	if err := s.store.StoreRefreshToken(ctx, refresh, principal, refreshExpiresAt); err != nil {
		return TokenPair{}, fmt.Errorf("store refresh token: %w", err)
	}
	return TokenPair{
		AccessToken: access, RefreshToken: refresh, TokenType: "Bearer",
		ExpiresIn: int64(s.config.AccessTokenTTL.Seconds()), RefreshExpiresAt: refreshExpiresAt,
	}, nil
}

func (s *Service) invalidateTenant(tenantID string) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	prefix := tenantID + ":"
	for key := range s.cache {
		if len(key) >= len(prefix) && key[:len(prefix)] == prefix {
			delete(s.cache, key)
		}
	}
}

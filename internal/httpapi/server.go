package httpapi

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"multitenant/internal/domain"
	"multitenant/internal/repository"
	"multitenant/internal/service"
)

type principalKey struct{}

type Server struct {
	service          *service.Service
	platformAdminKey string
}

func New(service *service.Service, platformAdminKey string) http.Handler {
	s := &Server{service: service, platformAdminKey: platformAdminKey}
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("POST /api/v1/tenants", s.createTenant)
	mux.HandleFunc("PATCH /api/v1/tenants/{id}", s.updateTenantPlatform)
	mux.HandleFunc("POST /api/v1/auth/login", s.login)
	mux.HandleFunc("POST /api/v1/auth/refresh", s.refresh)

	mux.Handle("GET /api/v1/tenant", s.protect("tenant", "read", s.getTenant))
	mux.Handle("PATCH /api/v1/tenant", s.protect("tenant", "manage", s.updateTenant))
	mux.Handle("GET /api/v1/users", s.protect("user", "read", s.listUsers))
	mux.Handle("POST /api/v1/users", s.protect("user", "create", s.createUser))
	mux.Handle("PATCH /api/v1/users/{id}", s.protect("user", "update", s.updateUser))
	mux.Handle("DELETE /api/v1/users/{id}", s.protect("user", "delete", s.deleteUser))
	mux.Handle("GET /api/v1/roles", s.protect("role", "read", s.listRoles))
	mux.Handle("POST /api/v1/roles", s.protect("role", "create", s.createRole))
	mux.Handle("PUT /api/v1/roles/{roleID}/users/{userID}", s.protect("role", "assign", s.assignRole))
	mux.Handle("DELETE /api/v1/roles/{roleID}/users/{userID}", s.protect("role", "assign", s.unassignRole))
	mux.Handle("GET /api/v1/permissions", s.protect("permission", "read", s.listPermissions))
	mux.Handle("PUT /api/v1/roles/{roleID}/permissions", s.protect("permission", "grant", s.grantPermission))
	mux.Handle("DELETE /api/v1/roles/{roleID}/permissions", s.protect("permission", "grant", s.revokePermission))
	mux.Handle("GET /api/v1/audit-logs", s.protect("audit", "read", s.auditLogs))

	return responseHeaders(mux)
}

type apiError struct {
	Error errorDetail `json:"error"`
}

type errorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		slog.Error("write JSON response", "error", err)
	}
}

func writeAPIError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, apiError{Error: errorDetail{Code: code, Message: message}})
}

func writeDomainError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, repository.ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "not_found", "resource not found")
	case errors.Is(err, repository.ErrConflict):
		writeAPIError(w, http.StatusConflict, "conflict", "resource already exists")
	case errors.Is(err, repository.ErrUnauthenticated):
		writeAPIError(w, http.StatusUnauthorized, "unauthorized", "invalid credentials or token")
	default:
		slog.Error("request failed", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "request could not be completed")
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, destination any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "request body must be valid JSON")
		return false
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "request body must contain one JSON value")
		return false
	}
	return true
}

func principalFrom(r *http.Request) domain.Principal {
	principal, _ := r.Context().Value(principalKey{}).(domain.Principal)
	return principal
}

func (s *Server) protect(resource, action string, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := strings.Fields(r.Header.Get("Authorization"))
		if len(header) != 2 || !strings.EqualFold(header[0], "Bearer") {
			writeAPIError(w, http.StatusUnauthorized, "unauthorized", "bearer token required")
			return
		}
		principal, err := s.service.ParseAccessToken(header[1])
		if err != nil {
			writeAPIError(w, http.StatusUnauthorized, "unauthorized", "invalid access token")
			return
		}
		active, err := s.service.IsActive(r.Context(), principal)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		if !active {
			writeAPIError(w, http.StatusUnauthorized, "unauthorized", "inactive tenant membership")
			return
		}
		allowed, err := s.service.HasPermission(r.Context(), principal, domain.Permission{Resource: resource, Action: action})
		if err != nil {
			writeDomainError(w, err)
			return
		}
		if !allowed {
			writeAPIError(w, http.StatusForbidden, "forbidden", "permission denied")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, principal)))
	})
}

func responseHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) isPlatformAdmin(r *http.Request) bool {
	provided := r.Header.Get("X-Platform-Admin-Key")
	return len(provided) == len(s.platformAdminKey) &&
		subtle.ConstantTimeCompare([]byte(provided), []byte(s.platformAdminKey)) == 1
}

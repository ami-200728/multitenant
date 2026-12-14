package httpapi

import (
	"net/http"
	"strconv"
	"strings"

	"multitenant/internal/domain"
)

func (s *Server) listRoles(w http.ResponseWriter, r *http.Request) {
	roles, err := s.service.ListRoles(r.Context(), principalFrom(r).TenantID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": roles})
}

func (s *Server) createRole(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	input.Name, input.Description = strings.TrimSpace(input.Name), strings.TrimSpace(input.Description)
	if input.Name == "" || len(input.Name) > 80 || len(input.Description) > 500 {
		writeAPIError(w, http.StatusBadRequest, "validation_error", "name is required and fields must fit their limits")
		return
	}
	role, err := s.service.CreateRole(r.Context(), principalFrom(r), input.Name, input.Description)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, role)
}

func (s *Server) assignRole(w http.ResponseWriter, r *http.Request) {
	roleID, userID := r.PathValue("roleID"), r.PathValue("userID")
	if !validUUID(roleID) || !validUUID(userID) {
		writeAPIError(w, http.StatusBadRequest, "validation_error", "roleID and userID must be UUIDs")
		return
	}
	if err := s.service.AssignRole(r.Context(), principalFrom(r), userID, roleID); err != nil {
		writeDomainError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) unassignRole(w http.ResponseWriter, r *http.Request) {
	roleID, userID := r.PathValue("roleID"), r.PathValue("userID")
	if !validUUID(roleID) || !validUUID(userID) {
		writeAPIError(w, http.StatusBadRequest, "validation_error", "roleID and userID must be UUIDs")
		return
	}
	if err := s.service.UnassignRole(r.Context(), principalFrom(r), userID, roleID); err != nil {
		writeDomainError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listPermissions(w http.ResponseWriter, r *http.Request) {
	permissions, err := s.service.ListPermissions(r.Context())
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": permissions})
}

func (s *Server) grantPermission(w http.ResponseWriter, r *http.Request) {
	roleID := r.PathValue("roleID")
	if !validUUID(roleID) {
		writeAPIError(w, http.StatusBadRequest, "validation_error", "roleID must be a UUID")
		return
	}
	var permission domain.Permission
	if !decodeJSON(w, r, &permission) {
		return
	}
	permission.Resource, permission.Action = strings.TrimSpace(permission.Resource), strings.TrimSpace(permission.Action)
	if permission.Resource == "" || permission.Action == "" || len(permission.Resource) > 80 || len(permission.Action) > 80 {
		writeAPIError(w, http.StatusBadRequest, "validation_error", "resource and action are required")
		return
	}
	if err := s.service.GrantPermission(r.Context(), principalFrom(r), roleID, permission); err != nil {
		writeDomainError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) revokePermission(w http.ResponseWriter, r *http.Request) {
	roleID := r.PathValue("roleID")
	if !validUUID(roleID) {
		writeAPIError(w, http.StatusBadRequest, "validation_error", "roleID must be a UUID")
		return
	}
	var permission domain.Permission
	if !decodeJSON(w, r, &permission) {
		return
	}
	permission.Resource, permission.Action = strings.TrimSpace(permission.Resource), strings.TrimSpace(permission.Action)
	if permission.Resource == "" || permission.Action == "" || len(permission.Resource) > 80 || len(permission.Action) > 80 {
		writeAPIError(w, http.StatusBadRequest, "validation_error", "resource and action are required")
		return
	}
	if err := s.service.RevokePermission(r.Context(), principalFrom(r), roleID, permission); err != nil {
		writeDomainError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) auditLogs(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if value := r.URL.Query().Get("limit"); value != "" {
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > 500 {
			writeAPIError(w, http.StatusBadRequest, "validation_error", "limit must be between 1 and 500")
			return
		}
		limit = n
	}
	logs, err := s.service.AuditLogs(r.Context(), principalFrom(r).TenantID, limit)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": logs})
}

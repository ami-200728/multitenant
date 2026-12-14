package httpapi

import (
	"net/http"
	"strconv"
	"strings"

	"multitenant/internal/domain"
)

func (s *Server) getTenant(w http.ResponseWriter, r *http.Request) {
	tenant, err := s.service.GetTenant(r.Context(), principalFrom(r).TenantID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, tenant)
}

func (s *Server) updateTenant(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Name string `json:"name"`
		Code string `json:"code"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	input.Name, input.Code = strings.TrimSpace(input.Name), strings.ToLower(strings.TrimSpace(input.Code))
	if input.Name == "" && input.Code == "" || len(input.Name) > 160 ||
		(input.Code != "" && !validCode(input.Code)) {
		writeAPIError(w, http.StatusBadRequest, "validation_error", "provide a valid tenant name or code")
		return
	}
	principal := principalFrom(r)
	tenant, err := s.service.UpdateTenant(r.Context(), principal, input.Name, input.Code, "")
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, tenant)
}

func (s *Server) updateTenantPlatform(w http.ResponseWriter, r *http.Request) {
	if !s.isPlatformAdmin(r) {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized", "platform administrator key required")
		return
	}
	id := r.PathValue("id")
	if !validUUID(id) {
		writeAPIError(w, http.StatusBadRequest, "validation_error", "id must be a UUID")
		return
	}
	var input struct {
		Name   string `json:"name"`
		Code   string `json:"code"`
		Status string `json:"status"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	input.Name, input.Code = strings.TrimSpace(input.Name), strings.ToLower(strings.TrimSpace(input.Code))
	if input.Name == "" && input.Code == "" && input.Status == "" ||
		len(input.Name) > 160 || (input.Code != "" && !validCode(input.Code)) ||
		(input.Status != "" && input.Status != "active" && input.Status != "suspended") {
		writeAPIError(w, http.StatusBadRequest, "validation_error", "provide valid tenant name, code, or status")
		return
	}
	tenant, err := s.service.UpdateTenant(r.Context(), domain.Principal{TenantID: id}, input.Name, input.Code, input.Status)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, tenant)
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	limit, offset := 50, 0
	var err error
	if value := r.URL.Query().Get("limit"); value != "" {
		limit, err = strconv.Atoi(value)
		if err != nil || limit < 1 || limit > 100 {
			writeAPIError(w, http.StatusBadRequest, "validation_error", "limit must be between 1 and 100")
			return
		}
	}
	if value := r.URL.Query().Get("offset"); value != "" {
		offset, err = strconv.Atoi(value)
		if err != nil || offset < 0 {
			writeAPIError(w, http.StatusBadRequest, "validation_error", "offset must be non-negative")
			return
		}
	}
	filter := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(filter) > 100 {
		writeAPIError(w, http.StatusBadRequest, "validation_error", "q must be at most 100 characters")
		return
	}
	page, err := s.service.ListUsers(r.Context(), principalFrom(r).TenantID, filter, limit, offset)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Email       string `json:"email"`
		Password    string `json:"password"`
		DisplayName string `json:"display_name"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	input.DisplayName = strings.TrimSpace(input.DisplayName)
	if !validEmail(input.Email) || !validPassword(input.Password) || input.DisplayName == "" || len(input.DisplayName) > 120 {
		writeAPIError(w, http.StatusBadRequest, "validation_error", "invalid email, password, or display_name")
		return
	}
	user, err := s.service.CreateUser(r.Context(), principalFrom(r), input.Email, input.Password, input.DisplayName)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, user)
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validUUID(id) {
		writeAPIError(w, http.StatusBadRequest, "validation_error", "id must be a UUID")
		return
	}
	var input struct {
		DisplayName string `json:"display_name"`
		Status      string `json:"status"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	input.DisplayName = strings.TrimSpace(input.DisplayName)
	if (input.DisplayName == "" && input.Status == "") ||
		(input.DisplayName != "" && len(input.DisplayName) > 120) ||
		(input.Status != "" && input.Status != "active" && input.Status != "suspended") {
		writeAPIError(w, http.StatusBadRequest, "validation_error", "provide a valid display_name or status")
		return
	}
	user, err := s.service.UpdateUser(r.Context(), principalFrom(r), id, input.DisplayName, input.Status)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, user)
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validUUID(id) {
		writeAPIError(w, http.StatusBadRequest, "validation_error", "id must be a UUID")
		return
	}
	if err := s.service.DeleteUser(r.Context(), principalFrom(r), id); err != nil {
		writeDomainError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func validUUID(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i, c := range id {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

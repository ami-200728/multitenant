package httpapi

import (
	"net/http"
	"net/mail"
	"strings"
)

type createTenantRequest struct {
	Name          string `json:"name"`
	Code          string `json:"code"`
	OwnerEmail    string `json:"owner_email"`
	OwnerPassword string `json:"owner_password"`
	OwnerName     string `json:"owner_name"`
}

func (s *Server) createTenant(w http.ResponseWriter, r *http.Request) {
	if !s.isPlatformAdmin(r) {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized", "platform administrator key required")
		return
	}
	var input createTenantRequest
	if !decodeJSON(w, r, &input) {
		return
	}
	input.Name, input.Code, input.OwnerName = strings.TrimSpace(input.Name), strings.ToLower(strings.TrimSpace(input.Code)), strings.TrimSpace(input.OwnerName)
	if input.Name == "" || len(input.Name) > 160 || !validCode(input.Code) ||
		!validEmail(input.OwnerEmail) || !validPassword(input.OwnerPassword) || input.OwnerName == "" || len(input.OwnerName) > 120 {
		writeAPIError(w, http.StatusBadRequest, "validation_error", "invalid tenant or owner fields")
		return
	}
	tenant, err := s.service.CreateTenant(r.Context(), input.Name, input.Code, input.OwnerEmail,
		input.OwnerPassword, input.OwnerName)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, tenant)
}

type loginRequest struct {
	Email      string `json:"email"`
	Password   string `json:"password"`
	TenantCode string `json:"tenant_code"`
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var input loginRequest
	if !decodeJSON(w, r, &input) {
		return
	}
	input.TenantCode = strings.ToLower(strings.TrimSpace(input.TenantCode))
	if !validEmail(input.Email) || input.Password == "" || len(input.Password) > 72 || input.TenantCode == "" {
		writeAPIError(w, http.StatusBadRequest, "validation_error", "email, password, and tenant_code are required")
		return
	}
	pair, err := s.service.Login(r.Context(), input.Email, input.Password, input.TenantCode)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, pair)
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

func (s *Server) refresh(w http.ResponseWriter, r *http.Request) {
	var input refreshRequest
	if !decodeJSON(w, r, &input) {
		return
	}
	if input.RefreshToken == "" || len(input.RefreshToken) > 256 {
		writeAPIError(w, http.StatusBadRequest, "validation_error", "refresh_token is required")
		return
	}
	pair, err := s.service.Refresh(r.Context(), input.RefreshToken)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, pair)
}

func validEmail(value string) bool {
	if len(value) > 254 {
		return false
	}
	parsed, err := mail.ParseAddress(value)
	return err == nil && parsed.Address == value && strings.Contains(value, "@")
}

func validPassword(value string) bool {
	return len(value) >= 12 && len(value) <= 72
}

func validCode(value string) bool {
	if len(value) < 3 || len(value) > 63 {
		return false
	}
	for i, char := range value {
		valid := char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || (i > 0 && char == '-')
		if !valid {
			return false
		}
	}
	return value[0] != '-' && value[len(value)-1] != '-'
}

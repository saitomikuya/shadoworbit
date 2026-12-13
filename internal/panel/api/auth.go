package api

import (
	"errors"
	"net/http"

	"snell-panel/internal/panel/auth"
)

type loginRequest struct {
	Password string `json:"password"`
}

type loginResponse struct {
	Token string `json:"token"`
}

type changePasswordRequest struct {
	OldPassword string `json:"old_password"`
	NewPassword string `json:"new_password"`
}

func (s *server) handleLogin(w http.ResponseWriter, r *http.Request) {
	useCookie := r.Header.Get("X-ShadowOrbit-Request") != ""
	if useCookie && !browserRequest(r) {
		writeError(w, http.StatusForbidden, "same-origin request required")
		return
	}

	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	finish, ok := s.loginAttempts.begin(w, r)
	if !ok {
		return
	}
	failed := true
	defer func() { finish(failed) }()
	token, err := s.auth.Login(r.Context(), req.Password)
	if err != nil {
		if errors.Is(err, auth.ErrInvalidCredentials) {
			writeError(w, http.StatusUnauthorized, "invalid credentials")
			return
		}
		writeError(w, http.StatusInternalServerError, "login failed")
		return
	}

	failed = false
	if useCookie {
		setSession(w, r, token)
		writeJSON(w, http.StatusOK, map[string]bool{"authenticated": true})
		return
	}
	writeJSON(w, http.StatusOK, loginResponse{
		Token: token,
	})
}

func (s *server) handleAuthMe(w http.ResponseWriter, _ *http.Request, _ *auth.AdminClaims) {
	writeJSON(w, http.StatusOK, map[string]bool{
		"authenticated": true,
	})
}

func (s *server) handleChangePassword(w http.ResponseWriter, r *http.Request, _ *auth.AdminClaims) {
	var req changePasswordRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	err := s.auth.ChangePassword(r.Context(), req.OldPassword, req.NewPassword)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrInvalidCredentials):
			writeJSON(w, http.StatusUnauthorized, map[string]string{"code": "invalid_current_password", "error": "原密码不正确"})
		case errors.Is(err, auth.ErrEmptyPassword), errors.Is(err, auth.ErrPasswordTooLong):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "failed to change password")
		}
		return
	}

	setSession(w, r, "")
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

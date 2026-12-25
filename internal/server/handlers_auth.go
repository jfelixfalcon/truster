package server

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"truster/internal/auth"
	"truster/internal/store"
)

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	hasUsers, err := s.store.HasUsers()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to query auth state")
		return
	}

	oidcCfg, _ := s.store.LoadOIDCConfig(s.secretBox)
	oidcNorm := auth.NormalizeOIDCConfig(oidcCfg)
	oidcActive := oidcCfg.Enabled && auth.ValidateOIDCConfig(oidcNorm) == nil

	authenticated := false
	username := ""
	var userProfile any
	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
		if uid, u, err := s.store.ValidateSession(cookie.Value); err == nil {
			authenticated = true
			username = u
			if prof, perr := s.store.GetUserProfile(uid); perr == nil {
				userProfile = prof
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"setup_required":      !hasUsers && !oidcActive,
		"authenticated":       authenticated,
		"username":            username,
		"user":                userProfile,
		"oidc_enabled":        oidcActive,
		"oidc_provider_name":  oidcNorm.ProviderName,
		"disable_local_login": oidcActive && oidcCfg.DisableLocalLogin,
	})
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	hasUsers, err := s.store.HasUsers()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check setup state")
		return
	}
	if hasUsers {
		writeError(w, http.StatusForbidden, "initial setup has already been completed")
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if len(req.Username) < 3 {
		writeError(w, http.StatusBadRequest, "username must be at least 3 characters")
		return
	}
	if len(req.Password) < 8 {
		writeError(w, http.StatusBadRequest, "password must be at least 8 characters")
		return
	}

	userID, err := s.store.CreateUser(req.Username, req.Password)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "user already exists")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	tok, exp, err := s.store.CreateSession(userID, req.Username, 7*24*time.Hour)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}

	s.setSessionCookie(w, tok, exp)
	s.store.LogAudit(req.Username, "auth.setup", "user", userID, req.Username, "Initial administrator created", clientIP(r))
	prof, _ := s.store.GetUserProfile(userID)
	writeJSON(w, http.StatusCreated, map[string]any{
		"username": req.Username,
		"user":     prof,
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.allowRate("login:"+ip, 12, 5*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "too many login attempts; try again in a few minutes")
		return
	}

	oidcCfg, _ := s.store.LoadOIDCConfig(s.secretBox)
	if oidcCfg.Enabled && oidcCfg.DisableLocalLogin && auth.ValidateOIDCConfig(auth.NormalizeOIDCConfig(oidcCfg)) == nil {
		s.recordAuthMetric(r.Context(), "local", "failure")
		writeError(w, http.StatusForbidden, "local password login is disabled; sign in using OIDC SSO")
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request payload")
		return
	}

	userID, username, err := s.store.AuthenticateUser(req.Username, req.Password)
	if err != nil {
		s.recordAuthMetric(r.Context(), "local", "failure")
		s.store.LogAudit(strings.TrimSpace(req.Username), "auth.login_failed", "user", "", strings.TrimSpace(req.Username), "Invalid username or password", ip)
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}

	tok, exp, err := s.store.CreateSession(userID, username, 7*24*time.Hour)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}

	s.setSessionCookie(w, tok, exp)
	s.recordAuthMetric(r.Context(), "local", "success")
	s.store.LogAudit(username, "auth.login", "user", userID, username, "Admin logged in", ip)
	prof, _ := s.store.GetUserProfile(userID)
	writeJSON(w, http.StatusOK, map[string]any{
		"username": username,
		"user":     prof,
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
		if userID, username, err := s.store.ValidateSession(cookie.Value); err == nil {
			s.store.LogAudit(username, "auth.logout", "user", userID, username, "Admin logged out", clientIP(r))
		}
		_ = s.store.DeleteSession(cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cfg.TLSEnabled,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, userID, username string) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	if _, _, err := s.store.AuthenticateUser(username, req.CurrentPassword); err != nil {
		writeError(w, http.StatusUnauthorized, "current password is incorrect")
		return
	}
	if err := s.store.UpdateUserPassword(userID, req.NewPassword); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.LogAudit(username, "auth.password_changed", "user", userID, username, "Administrator password updated", clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) setSessionCookie(w http.ResponseWriter, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  expires,
		HttpOnly: true,
		Secure:   s.cfg.TLSEnabled,
		SameSite: http.SameSiteLaxMode,
	})
}

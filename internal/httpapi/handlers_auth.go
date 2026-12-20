package httpapi

import (
	"net/http"
)

const sessionCookieName = "sid"
const sessionMaxAge = 43200 // 12 小时

type authStatusResponse struct {
	SetupComplete bool `json:"setup_complete"`
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	complete, err := s.svc.IsSetupComplete(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, authStatusResponse{SetupComplete: complete})
}

type setupRequest struct {
	SetupToken string `json:"setup_token"`
	Password   string `json:"password"`
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	var req setupRequest
	if ae := decodeJSONBody(w, r, &req); ae != nil {
		s.writeError(w, r, ae)
		return
	}
	if err := s.svc.Setup(r.Context(), req.SetupToken, req.Password, s.caller(r)); err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, okResponse{OK: true})
}

type loginRequest struct {
	Password string `json:"password"`
}

type loginResponse struct {
	OK        bool   `json:"ok"`
	ExpiresAt string `json:"expires_at"`
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	var req loginRequest
	if ae := decodeJSONBody(w, r, &req); ae != nil {
		s.writeError(w, r, ae)
		return
	}
	token, expiresAt, err := s.svc.Login(r.Context(), req.Password, s.caller(r))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   sessionMaxAge,
		Secure:   s.cfg.CookieSecure,
	})
	writeJSON(w, http.StatusOK, loginResponse{OK: true, ExpiresAt: expiresAt})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
		Secure:   s.cfg.CookieSecure,
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	token := sessionFrom(r.Context())
	if err := s.svc.Logout(r.Context(), token, s.caller(r)); err != nil {
		s.writeError(w, r, err)
		return
	}
	s.clearSessionCookie(w)
	writeJSON(w, http.StatusOK, okResponse{OK: true})
}

type meResponse struct {
	Authenticated bool `json:"authenticated"`
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	writeJSON(w, http.StatusOK, meResponse{Authenticated: true})
}

type changePasswordRequest struct {
	OldPassword string `json:"old_password"`
	NewPassword string `json:"new_password"`
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	var req changePasswordRequest
	if ae := decodeJSONBody(w, r, &req); ae != nil {
		s.writeError(w, r, ae)
		return
	}
	if err := s.svc.ChangePassword(r.Context(), sessionFrom(r.Context()), req.OldPassword, req.NewPassword, s.caller(r)); err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, okResponse{OK: true})
}

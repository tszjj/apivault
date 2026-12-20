package httpapi

import (
	"net/http"

	"apivault/internal/model"
	"apivault/internal/service"
)

type tokenListResponse struct {
	Items []model.Token `json:"items"`
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	items, err := s.svc.ListTokens(r.Context(), s.caller(r))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, tokenListResponse{Items: nonNilSlice(items)})
}

type createTokenRequest struct {
	Name string `json:"name"`
}

type createTokenResponse struct {
	Token     *model.Token `json:"token"`
	Plaintext string       `json:"plaintext"`
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	var req createTokenRequest
	if ae := decodeJSONBody(w, r, &req); ae != nil {
		s.writeError(w, r, ae)
		return
	}
	tok, plaintext, err := s.svc.CreateToken(r.Context(), s.caller(r), req.Name)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, createTokenResponse{Token: tok, Plaintext: plaintext})
}

func (s *Server) handleUpdateToken(w http.ResponseWriter, r *http.Request, params map[string]string) {
	id, ae := parseID(params["id"])
	if ae != nil {
		s.writeError(w, r, ae)
		return
	}
	var in service.TokenUpdate
	if ae := decodeJSONBody(w, r, &in); ae != nil {
		s.writeError(w, r, ae)
		return
	}
	out, err := s.svc.UpdateToken(r.Context(), s.caller(r), id, in)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request, params map[string]string) {
	id, ae := parseID(params["id"])
	if ae != nil {
		s.writeError(w, r, ae)
		return
	}
	if err := s.svc.RevokeToken(r.Context(), s.caller(r), id); err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, okResponse{OK: true})
}

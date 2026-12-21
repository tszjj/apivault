package httpapi

import (
	"net/http"

	"apivault/internal/model"
	"apivault/internal/service"
)

func (s *Server) handleListServices(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	page, pageSize, ae := parsePagination(r)
	if ae != nil {
		s.writeError(w, r, ae)
		return
	}
	q := r.URL.Query()
	items, total, err := s.svc.ListServices(r.Context(), s.caller(r), q.Get("q"), q.Get("tag"), page, pageSize)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, listResponse[model.Service]{
		Items:    nonNilSlice(items),
		Total:    total,
		Page:     page,
		PageSize: pageSize,
	})
}

func (s *Server) handleCreateService(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	var in service.ServiceInput
	if ae := decodeJSONBody(w, r, &in); ae != nil {
		s.writeError(w, r, ae)
		return
	}
	out, err := s.svc.CreateService(r.Context(), s.caller(r), in)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleGetService(w http.ResponseWriter, r *http.Request, params map[string]string) {
	id, ae := parseID(params["id"])
	if ae != nil {
		s.writeError(w, r, ae)
		return
	}
	out, err := s.svc.GetService(r.Context(), s.caller(r), id)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleUpdateService(w http.ResponseWriter, r *http.Request, params map[string]string) {
	id, ae := parseID(params["id"])
	if ae != nil {
		s.writeError(w, r, ae)
		return
	}
	var in service.ServiceInput
	if ae := decodeJSONBody(w, r, &in); ae != nil {
		s.writeError(w, r, ae)
		return
	}
	out, err := s.svc.UpdateService(r.Context(), s.caller(r), id, in)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDeleteService(w http.ResponseWriter, r *http.Request, params map[string]string) {
	id, ae := parseID(params["id"])
	if ae != nil {
		s.writeError(w, r, ae)
		return
	}
	out, err := s.svc.DeleteService(r.Context(), s.caller(r), id)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleCreateEndpoint(w http.ResponseWriter, r *http.Request, params map[string]string) {
	serviceID, ae := parseID(params["id"])
	if ae != nil {
		s.writeError(w, r, ae)
		return
	}
	var in service.EndpointInput
	if ae := decodeJSONBody(w, r, &in); ae != nil {
		s.writeError(w, r, ae)
		return
	}
	out, err := s.svc.CreateEndpoint(r.Context(), s.caller(r), serviceID, in)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleUpdateEndpoint(w http.ResponseWriter, r *http.Request, params map[string]string) {
	id, ae := parseID(params["id"])
	if ae != nil {
		s.writeError(w, r, ae)
		return
	}
	var in service.EndpointInput
	if ae := decodeJSONBody(w, r, &in); ae != nil {
		s.writeError(w, r, ae)
		return
	}
	out, err := s.svc.UpdateEndpoint(r.Context(), s.caller(r), id, in)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDeleteEndpoint(w http.ResponseWriter, r *http.Request, params map[string]string) {
	id, ae := parseID(params["id"])
	if ae != nil {
		s.writeError(w, r, ae)
		return
	}
	if err := s.svc.DeleteEndpoint(r.Context(), s.caller(r), id); err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, okResponse{OK: true})
}

func (s *Server) handleCreateCredential(w http.ResponseWriter, r *http.Request, params map[string]string) {
	serviceID, ae := parseID(params["id"])
	if ae != nil {
		s.writeError(w, r, ae)
		return
	}
	var in service.CredentialInput
	if ae := decodeJSONBody(w, r, &in); ae != nil {
		s.writeError(w, r, ae)
		return
	}
	out, err := s.svc.CreateCredential(r.Context(), s.caller(r), serviceID, in)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleUpdateCredential(w http.ResponseWriter, r *http.Request, params map[string]string) {
	id, ae := parseID(params["id"])
	if ae != nil {
		s.writeError(w, r, ae)
		return
	}
	var in service.CredentialInput
	if ae := decodeJSONBody(w, r, &in); ae != nil {
		s.writeError(w, r, ae)
		return
	}
	out, err := s.svc.UpdateCredential(r.Context(), s.caller(r), id, in)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDeleteCredential(w http.ResponseWriter, r *http.Request, params map[string]string) {
	id, ae := parseID(params["id"])
	if ae != nil {
		s.writeError(w, r, ae)
		return
	}
	if err := s.svc.DeleteCredential(r.Context(), s.caller(r), id); err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, okResponse{OK: true})
}

type revealResponse struct {
	Value  string `json:"value,omitempty"`
	Value2 string `json:"value2,omitempty"`
}

func (s *Server) handleRevealCredential(w http.ResponseWriter, r *http.Request, params map[string]string) {
	id, ae := parseID(params["id"])
	if ae != nil {
		s.writeError(w, r, ae)
		return
	}
	value, value2, err := s.svc.RevealCredential(r.Context(), s.caller(r), id)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, revealResponse{Value: value, Value2: value2})
}

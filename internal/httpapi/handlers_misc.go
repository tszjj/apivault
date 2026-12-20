package httpapi

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"apivault/internal/apperr"
	"apivault/internal/model"
)

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	page, pageSize, ae := parsePagination(r)
	if ae != nil {
		s.writeError(w, r, ae)
		return
	}
	q := r.URL.Query()
	from := q.Get("from")
	to := q.Get("to")
	if from != "" {
		if _, err := time.Parse(time.RFC3339, from); err != nil {
			s.writeError(w, r, apperr.Validation("from 必须为 RFC3339 时间格式"))
			return
		}
	}
	if to != "" {
		if _, err := time.Parse(time.RFC3339, to); err != nil {
			s.writeError(w, r, apperr.Validation("to 必须为 RFC3339 时间格式"))
			return
		}
	}
	filter := model.AuditFilter{
		From:       from,
		To:         to,
		SourceType: q.Get("source_type"),
		SourceName: q.Get("source_name"),
		Action:     q.Get("action"),
		Page:       page,
		PageSize:   pageSize,
	}
	items, total, err := s.svc.ListAudit(r.Context(), s.caller(r), filter)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, listResponse[model.AuditLog]{
		Items:    nonNilSlice(items),
		Total:    total,
		Page:     page,
		PageSize: pageSize,
	})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	out, err := s.svc.GetSettings(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

type updateSettingsRequest struct {
	ExpiryWarnDays int `json:"expiry_warn_days"`
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	var req updateSettingsRequest
	if ae := decodeJSONBody(w, r, &req); ae != nil {
		s.writeError(w, r, ae)
		return
	}
	out, err := s.svc.UpdateSettings(r.Context(), s.caller(r), req.ExpiryWarnDays)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	include := false
	if raw := r.URL.Query().Get("include_credentials"); raw != "" {
		b, err := strconv.ParseBool(raw)
		if err != nil {
			s.writeError(w, r, apperr.Validation("include_credentials 只能为 true 或 false"))
			return
		}
		include = b
	}
	out, err := s.svc.Export(r.Context(), s.caller(r), include)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleImport(w http.ResponseWriter, r *http.Request, _ map[string]string) {
	var data model.ExportData
	if ae := decodeJSONBody(w, r, &data); ae != nil {
		s.writeError(w, r, ae)
		return
	}
	res, err := s.svc.Import(r.Context(), s.caller(r), &data)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleHealthz 存活探针：恒 200 text/plain "ok"，无鉴权。
func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte("method not allowed"))
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

// handleReadyz 就绪探针：校验数据库可读、迁移版本完整（主密钥已在服务构造阶段加载），失败返回 503。
func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSON(w, http.StatusMethodNotAllowed, errorEnvelope{Error: errorBody{Code: "METHOD_NOT_ALLOWED", Message: "请求方法不被支持"}})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	st, err := s.svc.GetSettings(ctx)
	if err != nil || st.SchemaVersion <= 0 || st.DBPath == "" {
		slog.Error("就绪探针检查未通过",
			"request_id", requestIDFrom(r.Context()),
			"error", err,
			"schema_version", st.SchemaVersion,
		)
		writeJSON(w, http.StatusServiceUnavailable, errorEnvelope{Error: errorBody{Code: "NOT_READY", Message: "服务尚未就绪"}})
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Status string `json:"status"`
	}{Status: "ready"})
}

package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"apivault/internal/apperr"
)

const maxBodyBytes int64 = 1 << 20 // 1 MiB

type errorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type errorEnvelope struct {
	Error errorBody `json:"error"`
}

type okResponse struct {
	OK bool `json:"ok"`
}

// writeJSON 输出 JSON 响应，统一使用 application/json; charset=utf-8。
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	if err := enc.Encode(v); err != nil {
		slog.Debug("写入 JSON 响应失败", "error", err)
	}
}

// writeError 统一错误输出：apperr 按其状态码/错误码输出，其余一律 500 INTERNAL_ERROR 并记录日志。
func (s *Server) writeError(w http.ResponseWriter, r *http.Request, err error) {
	if ae, ok := apperr.As(err); ok {
		status := ae.HTTPStatus
		if status < 400 || status > 599 {
			status = http.StatusInternalServerError
		}
		if status >= 500 {
			slog.Error("请求处理失败",
				"request_id", requestIDFrom(r.Context()),
				"method", r.Method,
				"path", r.URL.Path,
				"error", ae.Error(),
			)
		}
		// 429 统一携带 Retry-After，告知客户端重试间隔（秒）。
		if ae.Code == "RATE_LIMITED" {
			w.Header().Set("Retry-After", "60")
		}
		writeJSON(w, status, errorEnvelope{Error: errorBody{Code: ae.Code, Message: ae.Message}})
		return
	}
	slog.Error("请求处理发生内部错误",
		"request_id", requestIDFrom(r.Context()),
		"method", r.Method,
		"path", r.URL.Path,
		"error", err,
	)
	writeJSON(w, http.StatusInternalServerError, errorEnvelope{Error: errorBody{Code: "INTERNAL_ERROR", Message: "服务器内部错误"}})
}

// decodeJSONBody 解析请求体：上限 1 MiB、拒绝未知字段、仅允许单个 JSON 值。
// 任何解析失败都映射为 400 VALIDATION_ERROR。
func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) *apperr.Error {
	if r.Body == nil {
		return apperr.Validation("请求体不能为空")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	if err := dec.Decode(dst); err != nil {
		return decodeErr(err)
	}
	// 拒绝 JSON 对象之后的多余内容（如两个连续对象或尾随垃圾）。
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return apperr.Validation("请求体只能包含一个 JSON 对象")
		}
		return decodeErr(err)
	}
	return nil
}

func decodeErr(err error) *apperr.Error {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		return apperr.Validation("请求体超过大小限制（最大 1 MiB）")
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return apperr.Validation("请求体不是完整的 JSON")
	}
	msg := err.Error()
	if strings.HasPrefix(msg, "json: unknown field ") {
		field := strings.TrimPrefix(msg, "json: unknown field ")
		return apperr.Validation("请求体包含未知字段 " + field)
	}
	return apperr.Validation("请求体不是合法的 JSON 或字段类型不正确")
}

// parseID 解析路径中的正整数 id；非正整数一律 400 VALIDATION_ERROR。
func parseID(raw string) (int64, *apperr.Error) {
	if raw == "" {
		return 0, apperr.Validation("id 必须为正整数")
	}
	for _, c := range raw {
		if c < '0' || c > '9' {
			return 0, apperr.Validation("id 必须为正整数")
		}
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v <= 0 {
		return 0, apperr.Validation("id 必须为正整数")
	}
	return v, nil
}

// parsePagination 解析 page / page_size：默认 1 / 20，page_size 上限 100；非法或越界一律 400。
func parsePagination(r *http.Request) (page, pageSize int, ae *apperr.Error) {
	q := r.URL.Query()
	page = 1
	pageSize = 20
	if raw := q.Get("page"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil {
			return 0, 0, apperr.Validation("page 必须为正整数")
		}
		if v < 1 {
			return 0, 0, apperr.Validation("page 必须大于等于 1")
		}
		page = v
	}
	if raw := q.Get("page_size"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil {
			return 0, 0, apperr.Validation("page_size 必须为正整数")
		}
		if v < 1 || v > 100 {
			return 0, 0, apperr.Validation("page_size 取值范围为 1-100")
		}
		pageSize = v
	}
	return page, pageSize, nil
}

// listResponse 是分页列表的统一响应结构。
type listResponse[T any] struct {
	Items    []T `json:"items"`
	Total    int `json:"total"`
	Page     int `json:"page"`
	PageSize int `json:"page_size"`
}

func nonNilSlice[T any](in []T) []T {
	if in == nil {
		return []T{}
	}
	return in
}

// Package apperr 定义与传输层解耦的统一错误类型。
package apperr

import "errors"

type Error struct {
	Code       string
	Message    string
	HTTPStatus int
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func New(code, message string, status int) *Error {
	return &Error{Code: code, Message: message, HTTPStatus: status}
}

func Validation(msg string) *Error   { return New("VALIDATION_ERROR", msg, 400) }
func Unauthorized(msg string) *Error { return New("UNAUTHORIZED", msg, 401) }
func Forbidden(msg string) *Error    { return New("FORBIDDEN", msg, 403) }
func NotFound(msg string) *Error     { return New("NOT_FOUND", msg, 404) }
func Conflict(msg string) *Error     { return New("CONFLICT", msg, 409) }
func Gone(msg string) *Error         { return New("GONE", msg, 410) }
func RateLimited(msg string) *Error  { return New("RATE_LIMITED", msg, 429) }
func Internal(msg string) *Error     { return New("INTERNAL_ERROR", msg, 500) }

// As 从错误链中提取 *Error。
func As(err error) (*Error, bool) {
	var e *Error
	if errors.As(err, &e) {
		return e, true
	}
	return nil, false
}

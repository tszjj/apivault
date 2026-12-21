package service

import (
	"strings"
	"time"
	"unicode/utf8"

	"apivault/internal/apperr"
)

const (
	maxNameRunes     = 100
	maxURLRunes      = 2048
	maxNotesRunes    = 4000
	maxTagsPerEntity = 20
	maxTagRunes      = 50
	maxSecretBytes   = 8 * 1024
	defaultPageSize  = 20
	maxPageSize      = 100
)

var allowedMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true,
	"DELETE": true, "HEAD": true, "OPTIONS": true,
}

// nameKey 生成服务名唯一键：lower(trim(name))。
func nameKey(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

// validateServiceInput 校验并规范化服务输入。
func validateServiceInput(in ServiceInput) (ServiceInput, error) {
	out := ServiceInput{}
	out.Name = strings.TrimSpace(in.Name)
	if n := utf8.RuneCountInString(out.Name); n < 1 || n > maxNameRunes {
		return out, apperr.Validation("服务名称长度必须在 1-100 个字符之间")
	}
	var err error
	if out.Website, err = validateOptionalURL("官网地址", in.Website); err != nil {
		return out, err
	}
	if out.ConsoleURL, err = validateOptionalURL("控制台地址", in.ConsoleURL); err != nil {
		return out, err
	}
	if out.DocsURL, err = validateOptionalURL("文档地址", in.DocsURL); err != nil {
		return out, err
	}
	out.Notes = strings.TrimSpace(in.Notes)
	if utf8.RuneCountInString(out.Notes) > maxNotesRunes {
		return out, apperr.Validation("备注长度不能超过 4000 个字符")
	}
	if out.Tags, err = validateTags(in.Tags); err != nil {
		return out, err
	}
	return out, nil
}

// validateOptionalURL 校验可选 URL 字段：为空，或以 http:// / https:// 开头。
func validateOptionalURL(label, raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", nil
	}
	if utf8.RuneCountInString(v) > maxURLRunes {
		return "", apperr.Validation(label + "长度不能超过 2048 个字符")
	}
	lv := strings.ToLower(v)
	if !strings.HasPrefix(lv, "http://") && !strings.HasPrefix(lv, "https://") {
		return "", apperr.Validation(label + "必须以 http:// 或 https:// 开头")
	}
	return v, nil
}

// validateTags 校验并规范化标签：trim 后 1-50 字符、去重（保持顺序）、最多 20 个。
func validateTags(tags []string) ([]string, error) {
	out := make([]string, 0, len(tags))
	seen := make(map[string]struct{}, len(tags))
	for _, raw := range tags {
		t := strings.TrimSpace(raw)
		if t == "" {
			return nil, apperr.Validation("标签不能为空")
		}
		if utf8.RuneCountInString(t) > maxTagRunes {
			return nil, apperr.Validation("单个标签长度不能超过 50 个字符")
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	if len(out) > maxTagsPerEntity {
		return nil, apperr.Validation("每个服务最多 20 个标签")
	}
	return out, nil
}

// validateEndpointInput 校验并规范化端点输入。
func validateEndpointInput(in EndpointInput) (EndpointInput, error) {
	out := EndpointInput{}
	out.Name = strings.TrimSpace(in.Name)
	if n := utf8.RuneCountInString(out.Name); n < 1 || n > maxNameRunes {
		return out, apperr.Validation("端点名称长度必须在 1-100 个字符之间")
	}
	m := strings.ToUpper(strings.TrimSpace(in.Method))
	if m == "" {
		m = "GET"
	}
	if !allowedMethods[m] {
		return out, apperr.Validation("HTTP 方法无效，仅支持 GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS")
	}
	out.Method = m
	u := strings.TrimSpace(in.URL)
	if n := utf8.RuneCountInString(u); n < 1 || n > maxURLRunes {
		return out, apperr.Validation("端点 URL 长度必须在 1-2048 个字符之间")
	}
	lu := strings.ToLower(u)
	if !strings.HasPrefix(lu, "http://") && !strings.HasPrefix(lu, "https://") && !strings.HasPrefix(u, "/") {
		return out, apperr.Validation("端点 URL 必须以 http(s):// 或 / 开头")
	}
	out.URL = u
	out.ParamsDesc = strings.TrimSpace(in.ParamsDesc)
	if utf8.RuneCountInString(out.ParamsDesc) > maxNotesRunes {
		return out, apperr.Validation("参数说明长度不能超过 4000 个字符")
	}
	out.Notes = strings.TrimSpace(in.Notes)
	if utf8.RuneCountInString(out.Notes) > maxNotesRunes {
		return out, apperr.Validation("备注长度不能超过 4000 个字符")
	}
	return out, nil
}

// validateCredentialInput 校验并规范化凭据输入。
// Secret 为第一值（SecretId / 用户名），Secret2 为第二值（API Key / 密码 / Token，创建时必填）。
// 第一值对所有类型均可选，不做非空校验，也不禁止 bearer 提交；更新时某个值为空表示保留原密文。
// expires_at 仅做格式与 UTC 规范化校验，"须晚于当前时间" 由调用方结合创建/更新场景判断。
func validateCredentialInput(in CredentialInput, creating bool) (CredentialInput, error) {
	out := CredentialInput{}
	out.Type = strings.ToLower(strings.TrimSpace(in.Type))
	switch out.Type {
	case "key", "bearer", "basic":
	default:
		return out, apperr.Validation("凭据类型无效，仅支持 key/bearer/basic")
	}
	out.Name = strings.TrimSpace(in.Name)
	if n := utf8.RuneCountInString(out.Name); n < 1 || n > maxNameRunes {
		return out, apperr.Validation("凭据名称长度必须在 1-100 个字符之间")
	}
	if len(in.Secret) > maxSecretBytes {
		return out, apperr.Validation("第一个值长度不能超过 8 KiB")
	}
	if len(in.Secret2) > maxSecretBytes {
		return out, apperr.Validation("第二个值长度不能超过 8 KiB")
	}
	if len(in.Secret)+len(in.Secret2) > 2*maxSecretBytes {
		return out, apperr.Validation("两个凭据值合计长度不能超过 16 KiB")
	}
	if creating && len(in.Secret2) == 0 {
		return out, apperr.Validation("第二个值不能为空")
	}
	out.Secret = in.Secret
	out.Secret2 = in.Secret2
	if in.ExpiresAt != nil {
		v := strings.TrimSpace(*in.ExpiresAt)
		if v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return out, apperr.Validation("到期时间格式无效，须为 RFC3339")
			}
			norm := formatTS(t)
			out.ExpiresAt = &norm
		}
	}
	out.Notes = strings.TrimSpace(in.Notes)
	if utf8.RuneCountInString(out.Notes) > maxNotesRunes {
		return out, apperr.Validation("备注长度不能超过 4000 个字符")
	}
	return out, nil
}

// validateCredentialUpdateSecrets 校验更新时的双值语义。
// 第一值对所有类型均可选；类型切换时须重新提交第二值，避免第二值语义错配。
func validateCredentialUpdateSecrets(norm CredentialInput, oldType string) error {
	if norm.Type != oldType && len(norm.Secret2) == 0 {
		return apperr.Validation("修改凭据类型时必须重新提交第二值")
	}
	return nil
}

// expiresAfter 判断到期时间（UTC RFC3339）是否晚于 now；nil 视为合法。
func expiresAfter(expiresAt *string, now time.Time) bool {
	if expiresAt == nil {
		return true
	}
	t, err := time.Parse(time.RFC3339, *expiresAt)
	if err != nil {
		return false
	}
	return t.After(now)
}

// validatePassword 校验密码策略：rune 长度 >= 10，且同时包含 ASCII 字母与数字。
func validatePassword(pw string) error {
	if utf8.RuneCountInString(pw) < 10 {
		return apperr.Validation("密码长度至少 10 个字符")
	}
	hasLetter, hasDigit := false, false
	for _, r := range pw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			hasLetter = true
		}
		if r >= '0' && r <= '9' {
			hasDigit = true
		}
	}
	if !hasLetter || !hasDigit {
		return apperr.Validation("密码必须同时包含字母和数字")
	}
	return nil
}

// validateTokenName 校验 Token 名称：trim 后 1-100 字符。
func validateTokenName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if n := utf8.RuneCountInString(name); n < 1 || n > maxNameRunes {
		return "", apperr.Validation("Token 名称长度必须在 1-100 个字符之间")
	}
	return name, nil
}

// normalizePagination 规范化分页参数：page 默认 1，page_size 默认 20、上限 100。
func normalizePagination(page, pageSize int) (int, int, error) {
	if page == 0 {
		page = 1
	}
	if page < 0 {
		return 0, 0, apperr.Validation("分页参数 page 必须为正整数")
	}
	if pageSize == 0 {
		pageSize = defaultPageSize
	}
	if pageSize < 0 || pageSize > maxPageSize {
		return 0, 0, apperr.Validation("分页参数 page_size 取值范围为 1-100")
	}
	return page, pageSize, nil
}

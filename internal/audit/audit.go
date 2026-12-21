// Package audit 提供审计摘要的脱敏与截断辅助函数。
package audit

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// MaxSummaryLen 审计摘要最大字符数（按 rune 计）。
const MaxSummaryLen = 500

// sensitiveKeys 是需要脱敏的**精确键名集合**（比较时统一转小写）。
// 由子串匹配改为精确匹配，避免 "keyword"、"monkey" 等正常字段名被误脱敏。
var sensitiveKeys = map[string]struct{}{
	"secret":        {},
	"secret2":       {},
	"secrets":       {},
	"password":      {},
	"old_password":  {},
	"new_password":  {},
	"passwd":        {},
	"pwd":           {},
	"token":         {},
	"access_token":  {},
	"refresh_token": {},
	"api_key":       {},
	"apikey":        {},
	"key":           {},
	"private_key":   {},
	"secret_key":    {},
	"credential":    {},
	"credentials":   {},
	"authorization": {},
	"cookie":        {},
	"session":       {},
	"sid":           {},
	"master_key":    {},
}

// IsSensitiveKey 判断键名是否敏感（不区分大小写，精确匹配键名集合）。
func IsSensitiveKey(key string) bool {
	_, ok := sensitiveKeys[strings.ToLower(strings.TrimSpace(key))]
	return ok
}

// Truncate 按 rune 截断字符串至 max 个字符；max <= 0 时不做截断。
func Truncate(s string, max int) string {
	if max <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max])
}

// Sanitize 递归替换 JSON 值中敏感键名对应的值为 "***"。
func Sanitize(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			if IsSensitiveKey(k) {
				out[k] = "***"
				continue
			}
			out[k] = Sanitize(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = Sanitize(item)
		}
		return out
	default:
		return v
	}
}

// Summarize 将任意值序列化为 JSON 摘要：敏感键值替换为 "***"，并截断至 MaxSummaryLen。
// 序列化失败时返回空对象的摘要。
func Summarize(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return Truncate(string(raw), MaxSummaryLen)
	}
	sanitized := Sanitize(generic)
	out, err := json.Marshal(sanitized)
	if err != nil {
		return "{}"
	}
	return Truncate(string(out), MaxSummaryLen)
}

// SummarizeFields 将 map 序列化为摘要：键按字典序稳定输出，敏感键值替换为 "***"，截断至 MaxSummaryLen。
func SummarizeFields(fields map[string]any) string {
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		v := fields[k]
		if IsSensitiveKey(k) {
			v = "***"
		}
		kb, _ := json.Marshal(k)
		vb, err := json.Marshal(v)
		if err != nil {
			vb = []byte("null")
		}
		parts = append(parts, string(kb)+":"+string(vb))
	}
	return Truncate("{"+strings.Join(parts, ",")+"}", MaxSummaryLen)
}

// Summaryf 格式化摘要并截断至 MaxSummaryLen。
func Summaryf(format string, args ...any) string {
	if len(args) == 0 {
		return Truncate(format, MaxSummaryLen)
	}
	return Truncate(fmt.Sprintf(format, args...), MaxSummaryLen)
}

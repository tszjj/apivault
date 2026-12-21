package audit

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestTruncate(t *testing.T) {
	if got := Truncate("abcdef", 3); got != "abc" {
		t.Fatalf("Truncate=%q", got)
	}
	if got := Truncate("abc", 3); got != "abc" {
		t.Fatalf("Truncate=%q", got)
	}
	long := strings.Repeat("中", 600)
	got := Truncate(long, MaxSummaryLen)
	if len([]rune(got)) != MaxSummaryLen {
		t.Fatalf("截断后 rune 数=%d，期望 %d", len([]rune(got)), MaxSummaryLen)
	}
	if got := Truncate("abc", 0); got != "abc" {
		t.Fatalf("max<=0 不应截断: %q", got)
	}
}

func TestIsSensitiveKey(t *testing.T) {
	// 精确键名匹配：命中集合内的键名视为敏感。
	for _, k := range []string{"secret", "secret2", "Secret2", "password", "old_password", "new_password", "token", "api_key", "apikey", "key", "private_key", "credential", "credentials", "authorization", "cookie", "session", "sid", "access_token", "refresh_token", "master_key"} {
		if !IsSensitiveKey(k) {
			t.Errorf("键 %q 应视为敏感", k)
		}
	}
	// 非集合内的键名不视为敏感（含含 key/secret 子串的正常字段名）。
	for _, k := range []string{"name", "website", "notes", "tag", "limit", "id", "keyword", "KEYWORD", "monkey", "keystone", "token_hash", "credential_id"} {
		if IsSensitiveKey(k) {
			t.Errorf("键 %q 不应视为敏感", k)
		}
	}
}

// TestSensitiveKeyExactRedaction 验证精确键名脱敏：keyword 保留，secret/password/token 替换为 ***。
func TestSensitiveKeyExactRedaction(t *testing.T) {
	out := Summarize(map[string]any{
		"keyword":  "weather",
		"secret":   "super-secret-value",
		"secret2":  "second-secret-value",
		"password": "p@ssw0rd",
		"token":    "avt_secret_token",
		"tag":      "prod",
	})
	if !strings.Contains(out, `"keyword":"weather"`) {
		t.Fatalf("keyword 应保留原值: %s", out)
	}
	for _, k := range []string{"secret", "secret2", "password", "token"} {
		if !strings.Contains(out, `"`+k+`":"***"`) {
			t.Fatalf("键 %s 应被替换为 ***: %s", k, out)
		}
	}
	for _, leak := range []string{"super-secret-value", "second-secret-value", "p@ssw0rd", "avt_secret_token"} {
		if strings.Contains(out, leak) {
			t.Fatalf("摘要泄露敏感值 %q: %s", leak, out)
		}
	}
	if !strings.Contains(out, `"tag":"prod"`) {
		t.Fatalf("非敏感键应保留: %s", out)
	}
}

func TestSummarizeRedactsAndTruncates(t *testing.T) {
	in := map[string]any{
		"name":   "weather",
		"secret": "super-secret-value",
		"nested": map[string]any{
			"password": "p@ss",
			"token":    "avt_xxx",
			"key":      "k1",
			"keep":     "ok",
		},
		"list": []any{map[string]any{"credential": "c1"}},
	}
	out := Summarize(in)
	if strings.Contains(out, "super-secret-value") || strings.Contains(out, "p@ss") || strings.Contains(out, "avt_xxx") || strings.Contains(out, `"c1"`) {
		t.Fatalf("摘要泄露敏感值: %s", out)
	}
	if !strings.Contains(out, `"secret":"***"`) || !strings.Contains(out, `"keep":"ok"`) || !strings.Contains(out, `"name":"weather"`) {
		t.Fatalf("摘要内容异常: %s", out)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("摘要应为合法 JSON: %v (%s)", err, out)
	}

	big := map[string]any{"notes": strings.Repeat("x", 2000)}
	outBig := Summarize(big)
	if len([]rune(outBig)) != MaxSummaryLen {
		t.Fatalf("超长摘要应截断到 %d rune，实际 %d", MaxSummaryLen, len([]rune(outBig)))
	}
}

func TestSummarizeFields(t *testing.T) {
	out := SummarizeFields(map[string]any{"b": 1, "a": "x", "secret": "s"})
	want := `{"a":"x","b":1,"secret":"***"}`
	if out != want {
		t.Fatalf("SummarizeFields=%s，期望 %s", out, want)
	}
}

func TestSummaryf(t *testing.T) {
	if got := Summaryf("id=%d name=%s", 7, "x"); got != "id=7 name=x" {
		t.Fatalf("Summaryf=%q", got)
	}
	if got := Summaryf("plain"); got != "plain" {
		t.Fatalf("Summaryf=%q", got)
	}
	if got := Summaryf("%s", strings.Repeat("y", 700)); len([]rune(got)) != MaxSummaryLen {
		t.Fatalf("Summaryf 应截断，实际 %d", len([]rune(got)))
	}
}

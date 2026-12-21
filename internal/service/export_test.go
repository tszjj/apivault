package service

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"apivault/internal/model"
)

func TestExportImportRoundTrip(t *testing.T) {
	e1 := newTestEnv(t)
	e1.setupAdmin()
	ctx := e1.ctx()
	admin := adminCaller()

	s1, err := e1.svc.CreateService(ctx, admin, ServiceInput{Name: "Alpha", Website: "https://a.example", ConsoleURL: "https://console.a.example", DocsURL: "https://docs.a.example", Notes: "n1", Tags: []string{"t1", "t2"}})
	if err != nil {
		t.Fatal(err)
	}
	s2, err := e1.svc.CreateService(ctx, admin, ServiceInput{Name: "Beta", Tags: []string{"t2"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e1.svc.CreateEndpoint(ctx, admin, s1.ID, EndpointInput{Name: "E1", Method: "POST", URL: "https://a.example/v1", ParamsDesc: "p", Notes: "en"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e1.svc.CreateEndpoint(ctx, admin, s2.ID, EndpointInput{Name: "E2", URL: "/v2"}); err != nil {
		t.Fatal(err)
	}
	future := e1.clock.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	const secret = "export-secret-plaintext-12345"
	if _, err := e1.svc.CreateCredential(ctx, admin, s1.ID, CredentialInput{Type: "bearer", Name: "token", Secret2: secret, ExpiresAt: strPtr(future), Notes: "cn"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e1.svc.UpdateSettings(ctx, admin, 30); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e1.svc.CreateToken(ctx, admin, "agent"); err != nil {
		t.Fatal(err)
	}

	// 不含凭据导出
	exp1, err := e1.svc.Export(ctx, admin, false)
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	if exp1.SchemaVersion != 2 || exp1.AppVersion != "test-1.0" || exp1.ExportedAt != "2026-12-20T10:00:00Z" {
		t.Fatalf("导出元数据异常: %+v", exp1)
	}
	if len(exp1.Services) != 2 || exp1.Settings.ExpiryWarnDays != 30 {
		t.Fatalf("导出内容异常: %+v", exp1)
	}
	if exp1.Services[0].Name != "Alpha" || len(exp1.Services[0].Tags) != 2 || len(exp1.Services[0].Endpoints) != 1 || len(exp1.Services[0].Credentials) != 0 {
		t.Fatalf("导出服务异常: %+v", exp1.Services[0])
	}
	if exp1.Services[0].Endpoints[0].ParamsDesc != "p" || exp1.Services[0].Endpoints[0].Method != "POST" || exp1.Services[0].Endpoints[0].URL != "https://a.example/v1" {
		t.Fatalf("导出端点异常: %+v", exp1.Services[0].Endpoints[0])
	}
	if exp1.Services[1].Endpoints == nil || exp1.Services[1].Tags == nil {
		t.Fatal("导出切片应为非 nil")
	}
	if e1.countAudit("data.export", "ok") != 1 {
		t.Fatal("应写 data.export 审计")
	}

	// 含凭据导出：仅密文与 nonce（base64），不含明文
	exp2, err := e1.svc.Export(ctx, admin, true)
	if err != nil {
		t.Fatalf("Export(includeCredentials): %v", err)
	}
	if len(exp2.Services[0].Credentials) != 1 {
		t.Fatalf("应导出凭据: %+v", exp2.Services[0].Credentials)
	}
	ec := exp2.Services[0].Credentials[0]
	if ec.Type != "bearer" || ec.Name != "token" || ec.KeyVersion != 1 || ec.Ciphertext != "" || ec.Nonce != "" || ec.Ciphertext2 == "" || ec.Nonce2 == "" || ec.ExpiresAt == nil || *ec.ExpiresAt != future || ec.Notes != "cn" {
		t.Fatalf("导出凭据字段异常: %+v", ec)
	}
	raw, _ := json.Marshal(exp2)
	if strings.Contains(string(raw), secret) {
		t.Fatal("导出文件不应包含凭据明文")
	}
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatalf("导出 JSON 非法: %v", err)
	}
	for _, k := range []string{"schemaVersion", "exportedAt", "appVersion", "services", "settings"} {
		if _, ok := generic[k]; !ok {
			t.Errorf("导出 JSON 缺少 camelCase 字段 %q", k)
		}
	}
	if strings.Contains(string(raw), "admin_password_hash") || strings.Contains(string(raw), "token_hash") {
		t.Fatal("导出不应包含敏感设置或 Token 哈希")
	}

	// 导入到同主密钥的新实例
	e2 := newTestEnv(t)
	e2.setupAdmin()
	res, err := e2.svc.Import(ctx, admin, exp2)
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	if res.Services != 2 || res.Endpoints != 2 || res.Credentials != 1 {
		t.Fatalf("导入统计异常: %+v", res)
	}
	if _, total, err := e2.svc.ListServices(ctx, admin, "", "", 1, 20); err != nil || total != 2 {
		t.Fatalf("导入后服务数: total=%d err=%v", total, err)
	}
	alpha, _, err := e2.svc.McpGetAPI(ctx, mcpCaller("auditor", false), nil, "Alpha")
	if err != nil {
		t.Fatalf("导入后查询失败: %v", err)
	}
	if len(alpha.Credentials) != 1 || len(alpha.Endpoints) != 1 || len(alpha.Tags) != 2 {
		t.Fatalf("导入后资产不完整: %+v", alpha)
	}
	if alpha.Credentials[0].Masked != "" || alpha.Credentials[0].Masked2 == "****" || alpha.Credentials[0].Masked2 == "" {
		t.Fatalf("同主密钥导入后应可脱敏显示: %+v", alpha.Credentials[0])
	}
	plain1, plain, err := e2.svc.RevealCredential(ctx, admin, alpha.Credentials[0].ID)
	if err != nil || plain1 != "" || plain != secret {
		t.Fatalf("导入后同主密钥应可解密: %q err=%v", plain, err)
	}
	settings, err := e2.svc.GetSettings(ctx)
	if err != nil || settings.ExpiryWarnDays != 30 {
		t.Fatalf("导入后设置异常: %+v err=%v", settings, err)
	}
	// 导入实例的管理员与 Token 不受影响
	if _, _, err := e2.svc.Login(ctx, "AdminPass123!", adminCallerIP("ip")); err != nil {
		t.Fatalf("导入不应影响管理员: %v", err)
	}
	if tokens, _ := e2.svc.ListTokens(ctx, admin); len(tokens) != 0 {
		t.Fatalf("导入不应带入 Token: %+v", tokens)
	}
	if e2.countAudit("data.import", "ok") != 1 {
		t.Fatal("应写 data.import 审计")
	}
	// 导出方数据不变
	if _, total, _ := e1.svc.ListServices(ctx, admin, "", "", 1, 20); total != 2 {
		t.Fatalf("导出方数据不应变化: %d", total)
	}

	// 导入到不同主密钥的新实例：可导入，但凭据不可解密且不崩溃
	e3 := openEnvAt(t, filepath.Join(t.TempDir(), "other-key.db"), testKey(0x22))
	e3.setupAdmin()
	if _, err := e3.svc.Import(ctx, admin, exp2); err != nil {
		t.Fatalf("不同主密钥导入应成功: %v", err)
	}
	alpha3, _, err := e3.svc.McpGetAPI(ctx, mcpCaller("auditor", false), nil, "Alpha")
	if err != nil || len(alpha3.Credentials) != 1 || alpha3.Credentials[0].Masked2 != "****" {
		t.Fatalf("不同主密钥应脱敏为 ****: %+v err=%v", alpha3, err)
	}
	_, _, err = e3.svc.RevealCredential(ctx, admin, alpha3.Credentials[0].ID)
	wantAppErr(t, err, 500, "DECRYPTION_FAILED")

	// 非法导入：版本错误 → Validation，原数据保持不变
	badVersion := *exp2
	badVersion.SchemaVersion = 1
	_, err = e2.svc.Import(ctx, admin, &badVersion)
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	if _, total, _ := e2.svc.ListServices(ctx, admin, "", "", 1, 20); total != 2 {
		t.Fatalf("失败导入不应清空数据: total=%d", total)
	}
	// 重复服务名
	dup := &model.ExportData{SchemaVersion: 2, Settings: model.ExportSettings{ExpiryWarnDays: 14}, Services: []model.ExportService{{Name: "Same"}, {Name: " same "}}}
	_, err = e2.svc.Import(ctx, admin, dup)
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	// 重复端点
	dupEp := &model.ExportData{SchemaVersion: 2, Settings: model.ExportSettings{ExpiryWarnDays: 14}, Services: []model.ExportService{{
		Name:      "DupEp",
		Endpoints: []model.ExportEndpoint{{Name: "a", Method: "GET", URL: "/x"}, {Name: "b", Method: "get", URL: " /x "}},
	}}}
	_, err = e2.svc.Import(ctx, admin, dupEp)
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	// 凭据第二值 nonce 长度错误
	badCred := &model.ExportData{SchemaVersion: 2, Settings: model.ExportSettings{ExpiryWarnDays: 14}, Services: []model.ExportService{{
		Name: "OnlyOne",
		Credentials: []model.ExportCredential{{
			Type: "key", Name: "k",
			Ciphertext2: base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")),
			Nonce2:      base64.StdEncoding.EncodeToString([]byte("short")),
			KeyVersion:  1,
		}},
	}}}
	_, err = e2.svc.Import(ctx, admin, badCred)
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	// 凭据密文非 base64
	badB64 := &model.ExportData{SchemaVersion: 2, Services: []model.ExportService{{
		Name:        "BadB64",
		Credentials: []model.ExportCredential{{Type: "key", Name: "k", Ciphertext2: "!!!not-base64!!!", Nonce2: base64.StdEncoding.EncodeToString(make([]byte, 12)), KeyVersion: 1}},
	}}}
	_, err = e2.svc.Import(ctx, admin, badB64)
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	// 服务字段非法
	badSvc := &model.ExportData{SchemaVersion: 2, Services: []model.ExportService{{Name: "Bad", Website: "ftp://x"}}}
	_, err = e2.svc.Import(ctx, admin, badSvc)
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	// 以上失败后原数据保持不变
	if _, total, _ := e2.svc.ListServices(ctx, admin, "", "", 1, 20); total != 2 {
		t.Fatalf("校验失败不应清空数据: total=%d", total)
	}
	if e2.countAudit("data.import", "error") < 5 {
		t.Fatalf("失败导入应写 error 审计，实际 %d", e2.countAudit("data.import", "error"))
	}
	// nil 数据
	_, err = e2.svc.Import(ctx, admin, nil)
	wantAppErr(t, err, 400, "VALIDATION_ERROR")

	// 合法空导入：清空全部服务并更新设置
	empty := &model.ExportData{SchemaVersion: 2, Settings: model.ExportSettings{ExpiryWarnDays: 10}, Services: []model.ExportService{}}
	res, err = e2.svc.Import(ctx, admin, empty)
	if err != nil || res.Services != 0 || res.Endpoints != 0 || res.Credentials != 0 {
		t.Fatalf("空导入: %+v err=%v", res, err)
	}
	if _, total, _ := e2.svc.ListServices(ctx, admin, "", "", 1, 20); total != 0 {
		t.Fatalf("空导入后应无服务: total=%d", total)
	}
	if st, _ := e2.svc.GetSettings(ctx); st.ExpiryWarnDays != 10 {
		t.Fatalf("空导入应更新设置: %+v", st)
	}

	// 导入历史过期凭据（expires_at 早于当前时间）允许，且标记 Expiring
	expired := e1.clock.Now().Add(-24 * time.Hour).UTC().Format(time.RFC3339)
	pastData := &model.ExportData{SchemaVersion: 2, Settings: model.ExportSettings{ExpiryWarnDays: 14}, Services: []model.ExportService{{
		Name: "Past",
		Credentials: []model.ExportCredential{{
			Type: "key", Name: "old",
			Ciphertext2: base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")),
			Nonce2:      base64.StdEncoding.EncodeToString(make([]byte, 12)),
			KeyVersion:  1, ExpiresAt: &expired,
		}},
	}}}
	res, err = e2.svc.Import(ctx, admin, pastData)
	if err != nil || res.Credentials != 1 {
		t.Fatalf("导入历史过期凭据应允许: %+v err=%v", res, err)
	}
	pastSvc, _, err := e2.svc.McpGetAPI(ctx, mcpCaller("auditor", false), nil, "Past")
	if err != nil {
		t.Fatalf("查询 Past 失败: %v", err)
	}
	if !pastSvc.Expiring || len(pastSvc.Credentials) != 1 || !pastSvc.Credentials[0].Expiring {
		t.Fatalf("过期凭据应标记 Expiring: %+v", pastSvc)
	}
}

func TestAuditFilteringAndSettings(t *testing.T) {
	e := newTestEnv(t)
	e.setupAdmin()
	ctx := e.ctx()
	admin := adminCaller()

	st, err := e.svc.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if st.ExpiryWarnDays != 14 || st.DBPath != e.dbPath || st.SchemaVersion != 2 || st.AppVersion != "test-1.0" {
		t.Fatalf("默认设置异常: %+v", st)
	}
	_, err = e.svc.UpdateSettings(ctx, admin, 0)
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	_, err = e.svc.UpdateSettings(ctx, admin, 366)
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	st, err = e.svc.UpdateSettings(ctx, admin, 30)
	if err != nil || st.ExpiryWarnDays != 30 {
		t.Fatalf("UpdateSettings: %+v err=%v", st, err)
	}

	// 到期阈值随设置生效
	s, err := e.svc.CreateService(ctx, admin, ServiceInput{Name: "S"})
	if err != nil {
		t.Fatal(err)
	}
	exp := e.clock.Now().Add(20 * 24 * time.Hour).UTC().Format(time.RFC3339)
	if _, err := e.svc.CreateCredential(ctx, admin, s.ID, CredentialInput{Type: "key", Name: "k", Secret: "id-123456789", Secret2: "secret-123456789", ExpiresAt: strPtr(exp)}); err != nil {
		t.Fatal(err)
	}
	if detail, _ := e.svc.GetService(ctx, admin, s.ID); detail == nil || !detail.Expiring {
		t.Fatal("30 天阈值下 20 天后到期应临期")
	}
	if _, err := e.svc.UpdateSettings(ctx, admin, 14); err != nil {
		t.Fatal(err)
	}
	if detail, _ := e.svc.GetService(ctx, admin, s.ID); detail == nil || detail.Expiring {
		t.Fatal("14 天阈值下 20 天后到期不应临期")
	}

	// RecordAudit：默认值、截断、校验
	e.clock.Advance(time.Hour) // 11:00:00Z
	if err := e.svc.RecordAudit(ctx, &model.AuditLog{SourceType: "system", SourceName: "system", Action: "system.tick", Summary: "tick"}); err != nil {
		t.Fatalf("RecordAudit: %v", err)
	}
	if err := e.svc.RecordAudit(ctx, nil); err == nil {
		t.Fatal("nil 审计应报错")
	}
	if err := e.svc.RecordAudit(ctx, &model.AuditLog{SourceType: "bad", Action: "x"}); err == nil {
		t.Fatal("非法来源类型应报错")
	}
	long := strings.Repeat("z", 800)
	if err := e.svc.RecordAudit(ctx, &model.AuditLog{SourceType: "mcp", SourceName: "agent", Action: "mcp.custom", Summary: long}); err != nil {
		t.Fatal(err)
	}
	items, _, _ := e.svc.ListAudit(ctx, admin, model.AuditFilter{Action: "mcp.custom", PageSize: 10})
	if len(items) != 1 || len([]rune(items[0].Summary)) != 500 || items[0].TS != "2026-12-20T11:00:00Z" || items[0].Status != "ok" {
		t.Fatalf("RecordAudit 截断/默认值异常: %+v", items)
	}

	// 列表与筛选
	all, total, err := e.svc.ListAudit(ctx, admin, model.AuditFilter{})
	if err != nil || total != len(all) || total < 6 {
		t.Fatalf("ListAudit 默认: total=%d len=%d err=%v", total, len(all), err)
	}
	for i := 1; i < len(all); i++ {
		if all[i-1].ID < all[i].ID {
			t.Fatal("审计应按 id DESC 排序")
		}
	}
	_, total, _ = e.svc.ListAudit(ctx, admin, model.AuditFilter{Action: "settings.update", PageSize: 50})
	if total != 4 { // 2 次失败 + 2 次成功
		t.Fatalf("settings.update 审计数=%d，期望 4", total)
	}
	items, total, _ = e.svc.ListAudit(ctx, admin, model.AuditFilter{SourceType: "system", PageSize: 50})
	if total != 1 || len(items) != 1 || items[0].Action != "system.tick" {
		t.Fatalf("按来源筛选: total=%d items=%+v", total, items)
	}
	_, total, _ = e.svc.ListAudit(ctx, admin, model.AuditFilter{SourceType: "mcp", SourceName: "agent", Action: "mcp.custom", PageSize: 50})
	if total != 1 {
		t.Fatalf("按来源名+动作筛选: total=%d", total)
	}
	_, total, _ = e.svc.ListAudit(ctx, admin, model.AuditFilter{SourceName: "nobody", PageSize: 50})
	if total != 0 {
		t.Fatalf("不存在的来源名应 0 条: %d", total)
	}
	// 时间范围含边界（11:00:00Z 有 system.tick 与 mcp.custom 两条）
	_, total, _ = e.svc.ListAudit(ctx, admin, model.AuditFilter{From: "2026-12-20T11:00:00Z", To: "2026-12-20T11:00:00Z", PageSize: 50})
	if total != 2 {
		t.Fatalf("时间边界含边界应命中 2 条: %d", total)
	}
	_, total, _ = e.svc.ListAudit(ctx, admin, model.AuditFilter{From: "2026-12-20T10:30:00Z", PageSize: 50})
	if total != 2 {
		t.Fatalf("From 筛选: %d", total)
	}
	_, total, _ = e.svc.ListAudit(ctx, admin, model.AuditFilter{To: "2026-12-20T10:00:00Z", PageSize: 50})
	if total == 0 {
		t.Fatal("To 筛选应命中 10:00 的审计")
	}
	// 时区偏移输入归一化为 UTC 比较
	_, total, _ = e.svc.ListAudit(ctx, admin, model.AuditFilter{From: "2026-12-20T19:00:00+08:00", To: "2026-12-20T19:00:00+08:00", PageSize: 50})
	if total != 2 {
		t.Fatalf("带偏移的时间应归一化比较: %d", total)
	}
	// 分页
	items, total, _ = e.svc.ListAudit(ctx, admin, model.AuditFilter{Page: 2, PageSize: 2})
	if total < 6 || len(items) != 2 {
		t.Fatalf("审计分页异常: total=%d len=%d", total, len(items))
	}
	// 非法参数
	_, _, err = e.svc.ListAudit(ctx, admin, model.AuditFilter{PageSize: 101})
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	_, _, err = e.svc.ListAudit(ctx, admin, model.AuditFilter{Page: -1})
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	_, _, err = e.svc.ListAudit(ctx, admin, model.AuditFilter{SourceType: "hacker"})
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	_, _, err = e.svc.ListAudit(ctx, admin, model.AuditFilter{From: "bad-time"})
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	_, _, err = e.svc.ListAudit(ctx, admin, model.AuditFilter{To: "2026-13-99"})
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
}

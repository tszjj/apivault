package service

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"apivault/internal/crypto"
	"apivault/internal/model"
)

func TestServiceCRUDAndValidation(t *testing.T) {
	e := newTestEnv(t)
	e.setupAdmin()
	ctx := e.ctx()
	c := adminCaller()

	// 校验失败用例
	badInputs := []struct {
		name string
		in   ServiceInput
	}{
		{"空名称", ServiceInput{Name: "   "}},
		{"名称过长", ServiceInput{Name: strings.Repeat("a", 101)}},
		{"官网非 http", ServiceInput{Name: "x", Website: "ftp://example.com"}},
		{"控制台非 http", ServiceInput{Name: "x", ConsoleURL: "example.com"}},
		{"文档非 http", ServiceInput{Name: "x", DocsURL: "javascript:alert(1)"}},
		{"URL 过长", ServiceInput{Name: "x", Website: "https://e.com/" + strings.Repeat("a", 2048)}},
		{"备注过长", ServiceInput{Name: "x", Notes: strings.Repeat("n", 4001)}},
		{"空标签", ServiceInput{Name: "x", Tags: []string{"ok", "  "}}},
		{"标签过长", ServiceInput{Name: "x", Tags: []string{strings.Repeat("t", 51)}}},
		{"标签过多", ServiceInput{Name: "x", Tags: []string{"t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9", "t10", "t11", "t12", "t13", "t14", "t15", "t16", "t17", "t18", "t19", "t20", "t21"}}},
	}
	for _, tc := range badInputs {
		if _, err := e.svc.CreateService(ctx, c, tc.in); err == nil {
			t.Errorf("%s: 期望校验失败", tc.name)
		} else {
			wantAppErr(t, err, 400, "VALIDATION_ERROR")
		}
	}

	// 正常创建：标签 trim、去重、保持顺序
	created, err := e.svc.CreateService(ctx, c, ServiceInput{
		Name:       "  Weather API  ",
		Website:    "https://weather.example",
		ConsoleURL: "https://console.weather.example",
		DocsURL:    "https://docs.weather.example",
		Notes:      "  天气预报  ",
		Tags:       []string{" ai ", "weather", "ai", "Search"},
	})
	if err != nil {
		t.Fatalf("CreateService: %v", err)
	}
	if created.ID == 0 || created.Name != "Weather API" {
		t.Fatalf("创建结果异常: %+v", created)
	}
	if len(created.Tags) != 3 || created.Tags[0] != "ai" || created.Tags[1] != "weather" || created.Tags[2] != "Search" {
		t.Fatalf("标签规范化异常: %#v", created.Tags)
	}
	if created.Notes != "天气预报" {
		t.Fatalf("备注应 trim: %q", created.Notes)
	}
	if created.CreatedAt != "2026-12-20T10:00:00Z" || created.UpdatedAt != created.CreatedAt {
		t.Fatalf("时间戳异常: %+v", created)
	}
	if created.EndpointCount != 0 || created.CredentialCount != 0 || created.Expiring {
		t.Fatalf("新建服务聚合字段异常: %+v", created)
	}

	// 名称唯一（不区分大小写、忽略首尾空白）
	_, err = e.svc.CreateService(ctx, c, ServiceInput{Name: "  weather api "})
	wantAppErr(t, err, 409, "CONFLICT")
	// 失败审计（status=error）存在
	if n := e.countAudit("service.create", "error"); n < 1 {
		t.Fatalf("失败的 service.create 应有 error 审计，实际 %d", n)
	}
	if n := e.countAudit("service.create", "ok"); n != 1 {
		t.Fatalf("成功的 service.create 审计数=%d，期望 1", n)
	}

	// 第二个服务（无标签，Tags 必须为非 nil 空切片）
	other, err := e.svc.CreateService(ctx, c, ServiceInput{Name: "Second"})
	if err != nil {
		t.Fatalf("CreateService second: %v", err)
	}
	if other.Tags == nil || len(other.Tags) != 0 {
		t.Fatalf("Tags 应非 nil 空切片: %#v", other.Tags)
	}

	// 详情
	detail, err := e.svc.GetService(ctx, c, created.ID)
	if err != nil {
		t.Fatalf("GetService: %v", err)
	}
	if detail.Name != "Weather API" || len(detail.Tags) != 3 || detail.Endpoints == nil || detail.Credentials == nil {
		t.Fatalf("详情异常: %+v", detail)
	}
	_, err = e.svc.GetService(ctx, c, 99999)
	wantAppErr(t, err, 404, "NOT_FOUND")
	_, err = e.svc.GetService(ctx, c, 0)
	wantAppErr(t, err, 404, "NOT_FOUND")

	// 列表：同时间戳 → id DESC
	items, total, err := e.svc.ListServices(ctx, c, "", "", 0, 0)
	if err != nil || total != 2 || len(items) != 2 {
		t.Fatalf("ListServices: total=%d len=%d err=%v", total, len(items), err)
	}
	if items[0].ID != other.ID || items[1].ID != created.ID {
		t.Fatalf("列表排序异常: %d %d", items[0].ID, items[1].ID)
	}
	if items[0].Tags == nil {
		t.Fatal("列表 Tags 应非 nil")
	}
	// 分页
	items, total, err = e.svc.ListServices(ctx, c, "", "", 2, 1)
	if err != nil || total != 2 || len(items) != 1 || items[0].ID != created.ID {
		t.Fatalf("分页异常: total=%d len=%d err=%v", total, len(items), err)
	}
	_, _, err = e.svc.ListServices(ctx, c, "", "", 0, 101)
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	_, _, err = e.svc.ListServices(ctx, c, "", "", -1, 10)
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	_, _, err = e.svc.ListServices(ctx, c, "", "", 1, -1)
	wantAppErr(t, err, 400, "VALIDATION_ERROR")

	// 更新：改名 + 整体替换标签
	e.clock.Advance(time.Minute)
	updated, err := e.svc.UpdateService(ctx, c, created.ID, ServiceInput{Name: "Weather API v2", Tags: []string{"forecast"}})
	if err != nil {
		t.Fatalf("UpdateService: %v", err)
	}
	if updated.Name != "Weather API v2" || len(updated.Tags) != 1 || updated.Tags[0] != "forecast" {
		t.Fatalf("更新结果异常: %+v", updated)
	}
	if updated.UpdatedAt != "2026-12-20T10:01:00Z" || updated.CreatedAt != "2026-12-20T10:00:00Z" {
		t.Fatalf("更新时间异常: %+v", updated)
	}
	// 更新后列表排序：更新的排前
	items, _, _ = e.svc.ListServices(ctx, c, "", "", 1, 20)
	if items[0].ID != created.ID {
		t.Fatalf("更新后应按 updated_at 倒序: %+v", items)
	}
	// 改名冲突
	_, err = e.svc.UpdateService(ctx, c, other.ID, ServiceInput{Name: "weather api v2"})
	wantAppErr(t, err, 409, "CONFLICT")
	// 更新不存在
	_, err = e.svc.UpdateService(ctx, c, 99999, ServiceInput{Name: "nope"})
	wantAppErr(t, err, 404, "NOT_FOUND")

	// 删除：级联统计
	ep, err := e.svc.CreateEndpoint(ctx, c, created.ID, EndpointInput{Name: "Get Forecast", URL: "/v1/forecast"})
	if err != nil {
		t.Fatalf("CreateEndpoint: %v", err)
	}
	if ep.Method != "GET" {
		t.Fatalf("默认 method 应为 GET: %q", ep.Method)
	}
	if _, err := e.svc.CreateCredential(ctx, c, created.ID, CredentialInput{Type: "key", Name: "k1", Secret: "secret-id-123456", Secret2: "secret-value-123456"}); err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}
	if _, err := e.svc.CreateCredential(ctx, c, created.ID, CredentialInput{Type: "bearer", Name: "k2", Secret2: "another-secret-123456"}); err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}
	res, err := e.svc.DeleteService(ctx, c, created.ID)
	if err != nil {
		t.Fatalf("DeleteService: %v", err)
	}
	if res.Endpoints != 1 || res.Credentials != 2 {
		t.Fatalf("级联统计异常: %+v", res)
	}
	_, err = e.svc.GetService(ctx, c, created.ID)
	wantAppErr(t, err, 404, "NOT_FOUND")
	_, err = e.svc.DeleteService(ctx, c, created.ID)
	wantAppErr(t, err, 404, "NOT_FOUND")
	// 端点与凭据也应被级联删除
	if _, err := e.svc.UpdateEndpoint(ctx, c, ep.ID, EndpointInput{Name: "x", URL: "/x"}); err == nil {
		t.Fatal("服务删除后端点应被级联删除")
	}
}

func TestServiceSearchFilters(t *testing.T) {
	e := newTestEnv(t)
	e.setupAdmin()
	ctx := e.ctx()
	c := adminCaller()

	s1, _ := e.svc.CreateService(ctx, c, ServiceInput{Name: "Alpha Pay", Website: "https://pay.example", DocsURL: "https://docs.pay.example", Notes: "支付网关", Tags: []string{"pay", "core"}})
	s2, _ := e.svc.CreateService(ctx, c, ServiceInput{Name: "Beta 100% Real", Notes: "nothing", Tags: []string{"beta"}})
	s3, _ := e.svc.CreateService(ctx, c, ServiceInput{Name: "Gamma"})
	if _, err := e.svc.CreateEndpoint(ctx, c, s1.ID, EndpointInput{Name: "Create Order", Method: "post", URL: "/v1/orders"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateEndpoint(ctx, c, s2.ID, EndpointInput{Name: "Ping", URL: "https://beta.example/ping"}); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		q, tag string
		want   int64 // 0 表示期望 0 条
	}{
		{"alpha", "", s1.ID},
		{"PAY.EXAMPLE", "", s1.ID},
		{"docs.pay", "", s1.ID},
		{"支付", "", s1.ID},
		{"core", "", s1.ID},
		{"create order", "", s1.ID},
		{"/v1/orders", "", s1.ID},
		{"beta.example", "", s2.ID},
		{"%", "", s2.ID}, // LIKE 通配符被转义，仅匹配字面量 "100%"
		{"_", "", 0},
		{"zzz", "", 0},
		{"", "pay", s1.ID},
		{"", "beta", s2.ID},
		{"", "nope", 0},
	}
	for _, tc := range cases {
		items, total, err := e.svc.ListServices(ctx, c, tc.q, tc.tag, 1, 20)
		if err != nil {
			t.Fatalf("ListServices(q=%q tag=%q): %v", tc.q, tc.tag, err)
		}
		if tc.want == 0 {
			if total != 0 || len(items) != 0 {
				t.Errorf("q=%q tag=%q 期望 0 条，实际 total=%d", tc.q, tc.tag, total)
			}
			continue
		}
		if total != 1 || len(items) != 1 || items[0].ID != tc.want {
			t.Errorf("q=%q tag=%q 期望 id=%d，实际 total=%d items=%+v", tc.q, tc.tag, tc.want, total, items)
		}
	}
	_ = s3

	// 列表包含端点计数
	items, _, _ := e.svc.ListServices(ctx, c, "alpha", "", 1, 20)
	if len(items) != 1 || items[0].EndpointCount != 1 {
		t.Fatalf("列表端点计数异常: %+v", items)
	}
}

func TestEndpointCRUD(t *testing.T) {
	e := newTestEnv(t)
	e.setupAdmin()
	ctx := e.ctx()
	c := adminCaller()

	svc, _ := e.svc.CreateService(ctx, c, ServiceInput{Name: "Svc"})
	other, _ := e.svc.CreateService(ctx, c, ServiceInput{Name: "Other"})

	// 校验
	bad := []EndpointInput{
		{Name: "", URL: "/x"},
		{Name: strings.Repeat("n", 101), URL: "/x"},
		{Name: "x", Method: "TRACE", URL: "/x"},
		{Name: "x", URL: ""},
		{Name: "x", URL: "ftp://example.com"},
		{Name: "x", URL: "example.com/x"},
		{Name: "x", URL: "/" + strings.Repeat("u", 2048)},
		{Name: "x", URL: "/x", ParamsDesc: strings.Repeat("p", 4001)},
		{Name: "x", URL: "/x", Notes: strings.Repeat("n", 4001)},
	}
	for _, in := range bad {
		_, err := e.svc.CreateEndpoint(ctx, c, svc.ID, in)
		wantAppErr(t, err, 400, "VALIDATION_ERROR")
	}

	// 服务不存在
	_, err := e.svc.CreateEndpoint(ctx, c, 99999, EndpointInput{Name: "x", URL: "/x"})
	wantAppErr(t, err, 404, "NOT_FOUND")

	// 默认 GET、相对路径、method 小写转大写、空白 trim
	ep1, err := e.svc.CreateEndpoint(ctx, c, svc.ID, EndpointInput{Name: " List ", URL: " /v1/items "})
	if err != nil {
		t.Fatalf("CreateEndpoint: %v", err)
	}
	if ep1.Method != "GET" || ep1.URL != "/v1/items" || ep1.Name != "List" || ep1.ServiceID != svc.ID {
		t.Fatalf("端点规范化异常: %+v", ep1)
	}
	ep2, err := e.svc.CreateEndpoint(ctx, c, svc.ID, EndpointInput{Name: "Create", Method: " post ", URL: "https://api.example/v1/items"})
	if err != nil {
		t.Fatalf("CreateEndpoint: %v", err)
	}
	if ep2.Method != "POST" {
		t.Fatalf("method 应转大写: %q", ep2.Method)
	}

	// 唯一冲突 (service_id, method, url)
	_, err = e.svc.CreateEndpoint(ctx, c, svc.ID, EndpointInput{Name: "Dup", URL: "/v1/items"})
	wantAppErr(t, err, 409, "CONFLICT")
	// 不同 method 允许
	if _, err := e.svc.CreateEndpoint(ctx, c, svc.ID, EndpointInput{Name: "Delete", Method: "DELETE", URL: "/v1/items"}); err != nil {
		t.Fatalf("不同 method 应允许: %v", err)
	}
	// 不同服务相同 method+url 允许
	if _, err := e.svc.CreateEndpoint(ctx, c, other.ID, EndpointInput{Name: "List", URL: "/v1/items"}); err != nil {
		t.Fatalf("不同服务应允许相同端点: %v", err)
	}

	// 更新
	e.clock.Advance(time.Minute)
	upd, err := e.svc.UpdateEndpoint(ctx, c, ep1.ID, EndpointInput{Name: "List v2", Method: "patch", URL: "/v2/items", Notes: "n"})
	if err != nil {
		t.Fatalf("UpdateEndpoint: %v", err)
	}
	if upd.Name != "List v2" || upd.Method != "PATCH" || upd.URL != "/v2/items" || upd.UpdatedAt != "2026-12-20T10:01:00Z" {
		t.Fatalf("更新结果异常: %+v", upd)
	}
	// 更新为已存在键 → 409
	_, err = e.svc.UpdateEndpoint(ctx, c, ep1.ID, EndpointInput{Name: "x", Method: "POST", URL: "https://api.example/v1/items"})
	wantAppErr(t, err, 409, "CONFLICT")
	// 更新不存在
	_, err = e.svc.UpdateEndpoint(ctx, c, 99999, EndpointInput{Name: "x", URL: "/x"})
	wantAppErr(t, err, 404, "NOT_FOUND")
	// 更新校验失败
	_, err = e.svc.UpdateEndpoint(ctx, c, ep1.ID, EndpointInput{Name: "x", URL: "bad"})
	wantAppErr(t, err, 400, "VALIDATION_ERROR")

	// 详情包含端点（按 id 升序）
	detail, err := e.svc.GetService(ctx, c, svc.ID)
	if err != nil {
		t.Fatalf("GetService: %v", err)
	}
	if len(detail.Endpoints) != 3 || detail.EndpointCount != 3 {
		t.Fatalf("详情端点数异常: len=%d count=%d", len(detail.Endpoints), detail.EndpointCount)
	}
	if detail.Endpoints[0].ID != ep1.ID || detail.Endpoints[1].ID != ep2.ID {
		t.Fatalf("端点应按 id 升序: %+v", detail.Endpoints)
	}

	// 删除
	if err := e.svc.DeleteEndpoint(ctx, c, ep1.ID); err != nil {
		t.Fatalf("DeleteEndpoint: %v", err)
	}
	err = e.svc.DeleteEndpoint(ctx, c, ep1.ID)
	wantAppErr(t, err, 404, "NOT_FOUND")

	// 审计
	for _, action := range []string{"endpoint.create", "endpoint.update", "endpoint.delete"} {
		if e.countAudit(action, "ok") == 0 {
			t.Errorf("缺少 %s 成功审计", action)
		}
		if e.countAudit(action, "error") == 0 {
			t.Errorf("缺少 %s 失败审计", action)
		}
	}
}

func TestCredentialLifecycleAndReveal(t *testing.T) {
	e := newTestEnv(t)
	e.setupAdmin()
	ctx := e.ctx()
	c := adminCaller()

	svc, _ := e.svc.CreateService(ctx, c, ServiceInput{Name: "CredSvc"})
	const first1 = "id-live-ABCDEFGH"
	const secret1 = "sk-live-1234567890abcdef"
	future := e.clock.Now().Add(20 * 24 * time.Hour).UTC().Format(time.RFC3339)
	soon := e.clock.Now().Add(3 * 24 * time.Hour).UTC().Format(time.RFC3339)

	// 校验：第二值必填，第一值对所有类型均可选
	bad := []CredentialInput{
		{Type: "oauth", Name: "c", Secret: first1, Secret2: secret1},
		{Type: "", Name: "c", Secret: first1, Secret2: secret1},
		{Type: "key", Name: "", Secret: first1, Secret2: secret1},
		{Type: "key", Name: strings.Repeat("n", 101), Secret: first1, Secret2: secret1},
		{Type: "key", Name: "c", Secret: first1, Secret2: ""},
		{Type: "bearer", Name: "c", Secret2: ""},
		{Type: "key", Name: "c", Secret: strings.Repeat("s", 8193), Secret2: secret1},
		{Type: "key", Name: "c", Secret: first1, Secret2: strings.Repeat("s", 8193)},
		{Type: "key", Name: "c", Secret: first1, Secret2: secret1, ExpiresAt: strPtr("not-a-time")},
		{Type: "key", Name: "c", Secret: first1, Secret2: secret1, ExpiresAt: strPtr("2026-12-19T00:00:00Z")},
		{Type: "key", Name: "c", Secret: first1, Secret2: secret1, ExpiresAt: strPtr("2026-12-20T10:00:00Z")},
		{Type: "key", Name: "c", Secret: first1, Secret2: secret1, Notes: strings.Repeat("n", 4001)},
	}
	for _, in := range bad {
		_, err := e.svc.CreateCredential(ctx, c, svc.ID, in)
		wantAppErr(t, err, 400, "VALIDATION_ERROR")
	}
	_, err := e.svc.CreateCredential(ctx, c, 99999, CredentialInput{Type: "key", Name: "c", Secret: first1, Secret2: secret1})
	wantAppErr(t, err, 404, "NOT_FOUND")

	// 正常创建
	cred, err := e.svc.CreateCredential(ctx, c, svc.ID, CredentialInput{Type: "key", Name: " prod key ", Secret: first1, Secret2: secret1, ExpiresAt: strPtr(future), Notes: " n "})
	if err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}
	if cred.Masked != crypto.MaskSecret(first1) || cred.Masked2 != crypto.MaskSecret(secret1) {
		t.Fatalf("双值脱敏异常: %+v", cred)
	}
	if cred.Value != "" || cred.Value2 != "" {
		t.Fatalf("创建响应不应包含明文: %+v", cred)
	}
	if cred.Name != "prod key" || cred.Type != "key" || cred.Notes != "n" || cred.ServiceID != svc.ID {
		t.Fatalf("凭据规范化异常: %+v", cred)
	}
	if cred.Expiring || cred.ExpiresAt == nil || *cred.ExpiresAt != future {
		t.Fatalf("到期字段异常: %+v", cred)
	}

	// 短第二值 → ****；临期凭据 → Expiring=true
	shortCred, err := e.svc.CreateCredential(ctx, c, svc.ID, CredentialInput{Type: "bearer", Name: "short", Secret2: "abc"})
	if err != nil {
		t.Fatalf("CreateCredential short: %v", err)
	}
	if shortCred.Masked != "" || shortCred.Masked2 != "****" {
		t.Fatalf("bearer 应只显示第二值脱敏: %+v", shortCred)
	}
	soonCred, err := e.svc.CreateCredential(ctx, c, svc.ID, CredentialInput{Type: "basic", Name: "soon", Secret: "user", Secret2: "dXNlcjpwYXNz", ExpiresAt: strPtr(soon)})
	if err != nil {
		t.Fatalf("CreateCredential soon: %v", err)
	}
	if !soonCred.Expiring {
		t.Fatalf("3 天后到期的凭据应标记 Expiring: %+v", soonCred)
	}

	// 详情：脱敏 + 计数 + 服务 Expiring
	detail, err := e.svc.GetService(ctx, c, svc.ID)
	if err != nil {
		t.Fatalf("GetService: %v", err)
	}
	if detail.CredentialCount != 3 || len(detail.Credentials) != 3 {
		t.Fatalf("凭据计数异常: count=%d len=%d", detail.CredentialCount, len(detail.Credentials))
	}
	if !detail.Expiring {
		t.Fatal("存在临期凭据时服务 Expiring 应为 true")
	}
	found := false
	for _, cc := range detail.Credentials {
		if cc.ID == cred.ID {
			found = true
			if cc.Masked != crypto.MaskSecret(first1) || cc.Masked2 != crypto.MaskSecret(secret1) || cc.Value != "" || cc.Value2 != "" {
				t.Fatalf("详情凭据脱敏异常: %+v", cc)
			}
		}
	}
	if !found {
		t.Fatal("详情未包含凭据")
	}

	// Reveal 返回两个明文并写审计
	plain1, plain2, err := e.svc.RevealCredential(ctx, c, cred.ID)
	if err != nil || plain1 != first1 || plain2 != secret1 {
		t.Fatalf("RevealCredential: %q %q err=%v", plain1, plain2, err)
	}
	revealSummary := "credential_id=" + idStr(cred.ID) + " plaintext_exposed=true"
	if !e.auditContains(revealSummary) {
		t.Fatalf("缺少 reveal 审计摘要 %q", revealSummary)
	}
	_, _, err = e.svc.RevealCredential(ctx, c, 99999)
	wantAppErr(t, err, 404, "NOT_FOUND")

	// 更新：两个值留空保留原密文，只更新元数据
	newFuture := e.clock.Now().Add(40 * 24 * time.Hour).UTC().Format(time.RFC3339)
	upd, err := e.svc.UpdateCredential(ctx, c, cred.ID, CredentialInput{Type: "key", Name: "prod key v2", ExpiresAt: strPtr(newFuture), Notes: "updated"})
	if err != nil {
		t.Fatalf("UpdateCredential: %v", err)
	}
	if upd.Name != "prod key v2" || upd.Notes != "updated" || upd.Masked2 != crypto.MaskSecret(secret1) {
		t.Fatalf("更新结果异常: %+v", upd)
	}
	if p1, p2, err := e.svc.RevealCredential(ctx, c, cred.ID); err != nil || p1 != first1 || p2 != secret1 {
		t.Fatalf("留空 secret 应保留原明文: %q %q err=%v", p1, p2, err)
	}

	// 更新：只替换第二值
	const newSecret2 = "sk-live-NEWSECRET-987654321"
	upd2, err := e.svc.UpdateCredential(ctx, c, cred.ID, CredentialInput{Type: "key", Name: "prod key v3", Secret2: newSecret2, ExpiresAt: nil})
	if err != nil {
		t.Fatalf("UpdateCredential second value: %v", err)
	}
	if upd2.Masked != crypto.MaskSecret(first1) || upd2.Masked2 != crypto.MaskSecret(newSecret2) || upd2.ExpiresAt != nil {
		t.Fatalf("更新后脱敏/到期异常: %+v", upd2)
	}
	if p1, p2, err := e.svc.RevealCredential(ctx, c, cred.ID); err != nil || p1 != first1 || p2 != newSecret2 {
		t.Fatalf("新第二值解密异常: %q %q err=%v", p1, p2, err)
	}

	// 更新：类型切换必须重新提交对应值
	_, err = e.svc.UpdateCredential(ctx, c, cred.ID, CredentialInput{Type: "bearer", Name: "x"})
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	const token = "qa-bearer-token-123456789"
	bearer, err := e.svc.UpdateCredential(ctx, c, cred.ID, CredentialInput{Type: "bearer", Name: "bearer", Secret2: token, ExpiresAt: nil})
	if err != nil {
		t.Fatalf("UpdateCredential to bearer: %v", err)
	}
	if bearer.Masked != crypto.MaskSecret(first1) || bearer.Masked2 != crypto.MaskSecret(token) {
		t.Fatalf("切换 bearer 后应保留第一值: %+v", bearer)
	}
	if p1, p2, err := e.svc.RevealCredential(ctx, c, cred.ID); err != nil || p1 != first1 || p2 != token {
		t.Fatalf("bearer reveal 异常: %q %q err=%v", p1, p2, err)
	}

	// bearer 也允许提交第一值并更新（第一值非空不再被类型限制）
	const bearerFirst = "bearer-id-updated-123"
	updBearerFirst, err := e.svc.UpdateCredential(ctx, c, cred.ID, CredentialInput{Type: "bearer", Name: "bearer", Secret: bearerFirst})
	if err != nil {
		t.Fatalf("UpdateCredential bearer first value: %v", err)
	}
	if updBearerFirst.Masked != crypto.MaskSecret(bearerFirst) || updBearerFirst.Masked2 != crypto.MaskSecret(token) {
		t.Fatalf("bearer 更新第一值后脱敏异常: %+v", updBearerFirst)
	}
	if p1, p2, err := e.svc.RevealCredential(ctx, c, cred.ID); err != nil || p1 != bearerFirst || p2 != token {
		t.Fatalf("bearer 更新第一值后 reveal 异常: %q %q err=%v", p1, p2, err)
	}

	// 更新校验/404
	_, err = e.svc.UpdateCredential(ctx, c, cred.ID, CredentialInput{Type: "bad", Name: "x"})
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	_, err = e.svc.UpdateCredential(ctx, c, 99999, CredentialInput{Type: "key", Name: "x", Secret: first1, Secret2: secret1})
	wantAppErr(t, err, 404, "NOT_FOUND")

	// 审计摘要脱敏：两个 secret 均为 ***，且所有审计中不出现明文
	if !e.auditContains("secret=***") || !e.auditContains("secret2=***") {
		t.Fatal("凭据审计摘要应包含 secret=*** 与 secret2=***")
	}
	for _, l := range e.auditRows() {
		raw, _ := json.Marshal(l)
		for _, plain := range []string{first1, secret1, newSecret2, token, bearerFirst, "dXNlcjpwYXNz"} {
			if strings.Contains(string(raw), plain) {
				t.Fatalf("审计日志泄露凭据明文: %s", string(raw))
			}
		}
	}

	// 创建：第一值对所有类型可选
	noFirst, err := e.svc.CreateCredential(ctx, c, svc.ID, CredentialInput{Type: "key", Name: "no-first", Secret2: secret1})
	if err != nil {
		t.Fatalf("CreateCredential without first value: %v", err)
	}
	if noFirst.Masked != "" || noFirst.Masked2 != crypto.MaskSecret(secret1) {
		t.Fatalf("key 省略第一值时脱敏异常: %+v", noFirst)
	}
	const bearerFirstCreated = "bearer-id-create-123"
	bearerWithFirst, err := e.svc.CreateCredential(ctx, c, svc.ID, CredentialInput{Type: "bearer", Name: "bearer-with-first", Secret: bearerFirstCreated, Secret2: token})
	if err != nil {
		t.Fatalf("CreateCredential bearer with first value: %v", err)
	}
	if bearerWithFirst.Masked != crypto.MaskSecret(bearerFirstCreated) || bearerWithFirst.Masked2 != crypto.MaskSecret(token) {
		t.Fatalf("bearer 携带第一值时脱敏异常: %+v", bearerWithFirst)
	}

	// 删除
	if err := e.svc.DeleteCredential(ctx, c, cred.ID); err != nil {
		t.Fatalf("DeleteCredential: %v", err)
	}
	err = e.svc.DeleteCredential(ctx, c, cred.ID)
	wantAppErr(t, err, 404, "NOT_FOUND")
	_, _, err = e.svc.RevealCredential(ctx, c, cred.ID)
	wantAppErr(t, err, 404, "NOT_FOUND")

	for _, action := range []string{"credential.create", "credential.update", "credential.delete", "credential.reveal"} {
		if e.countAudit(action, "ok") == 0 {
			t.Errorf("缺少 %s 成功审计", action)
		}
		if e.countAudit(action, "error") == 0 {
			t.Errorf("缺少 %s 失败审计", action)
		}
	}
}

func TestUpdateExpiredCredentialKeepsUnchangedExpiry(t *testing.T) {
	e := newTestEnv(t)
	e.setupAdmin()
	ctx := e.ctx()
	c := adminCaller()
	svc, err := e.svc.CreateService(ctx, c, ServiceInput{Name: "Exp"})
	if err != nil {
		t.Fatal(err)
	}
	soon := e.clock.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	cred, err := e.svc.CreateCredential(ctx, c, svc.ID, CredentialInput{Type: "key", Name: "k", Secret: "id-abcdefgh", Secret2: "secret-abcdefgh", ExpiresAt: strPtr(soon)})
	if err != nil {
		t.Fatal(err)
	}
	// 时钟推进到过期之后
	e.clock.Advance(48 * time.Hour)
	// 沿用原 expires_at 编辑其他字段 → 允许
	upd, err := e.svc.UpdateCredential(ctx, c, cred.ID, CredentialInput{Type: "key", Name: "k2", ExpiresAt: strPtr(soon), Notes: "after expiry"})
	if err != nil {
		t.Fatalf("沿用原到期时间应允许编辑: %v", err)
	}
	if !upd.Expiring || upd.Notes != "after expiry" || upd.Name != "k2" {
		t.Fatalf("更新结果异常: %+v", upd)
	}
	// 传入另一个已过期时间 → 400
	otherPast := e.clock.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	_, err = e.svc.UpdateCredential(ctx, c, cred.ID, CredentialInput{Type: "key", Name: "k3", ExpiresAt: strPtr(otherPast)})
	wantAppErr(t, err, 400, "VALIDATION_ERROR")
	// 清空到期时间 → 允许
	cleared, err := e.svc.UpdateCredential(ctx, c, cred.ID, CredentialInput{Type: "key", Name: "k4", ExpiresAt: nil})
	if err != nil || cleared.ExpiresAt != nil || cleared.Expiring {
		t.Fatalf("清空到期时间异常: %+v err=%v", cleared, err)
	}
}

func TestCredentialDecryptFailureWithWrongMasterKey(t *testing.T) {
	dir := t.TempDir()
	dbFile := filepath.Join(dir, "wrongkey.db")
	e1 := openEnvAt(t, dbFile, testKey(0x11))
	e1.setupAdmin()
	ctx := e1.ctx()
	svc, err := e1.svc.CreateService(ctx, adminCaller(), ServiceInput{Name: "Svc"})
	if err != nil {
		t.Fatal(err)
	}
	cred, err := e1.svc.CreateCredential(ctx, adminCaller(), svc.ID, CredentialInput{Type: "key", Name: "k", Secret: "id-super-123", Secret2: "super-secret-value-123"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e1.st.Close(); err != nil {
		t.Fatalf("close e1: %v", err)
	}

	// 使用不同主密钥打开同一数据库
	e2 := openEnvAt(t, dbFile, testKey(0x22), func(c *Config) { c.SetupToken = "setup-token-123" })
	detail, err := e2.svc.GetService(ctx, adminCaller(), svc.ID)
	if err != nil {
		t.Fatalf("主密钥不匹配时 GetService 不应报错: %v", err)
	}
	if len(detail.Credentials) != 1 || detail.Credentials[0].Masked != "****" || detail.Credentials[0].Masked2 != "****" || detail.Credentials[0].Value != "" || detail.Credentials[0].Value2 != "" {
		t.Fatalf("解密失败时 Masked 应为 ****: %+v", detail.Credentials)
	}

	_, _, err = e2.svc.RevealCredential(ctx, adminCaller(), cred.ID)
	ae := wantAppErr(t, err, 500, "DECRYPTION_FAILED")
	if ae.Message != "凭据无法解密，主密钥可能不匹配" {
		t.Fatalf("错误信息不符: %q", ae.Message)
	}
	// 失败 reveal 写 error 审计
	items, _, err := e2.svc.ListAudit(ctx, adminCaller(), model.AuditFilter{Action: "credential.reveal", PageSize: 10})
	if err != nil || len(items) == 0 || items[0].Status != "error" {
		t.Fatalf("解密失败应写 error 审计: %+v err=%v", items, err)
	}
	// 更新凭据（不传 secret）不应崩溃，Masked 仍为 ****
	upd, err := e2.svc.UpdateCredential(ctx, adminCaller(), cred.ID, CredentialInput{Type: "key", Name: "k2"})
	if err != nil {
		t.Fatalf("解密失败时更新凭据不应报错: %v", err)
	}
	if upd.Masked != "****" {
		t.Fatalf("解密失败时 Masked 应为 ****: %+v", upd)
	}
}

package tests

import (
	"context"
	"database/sql"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"apivault/internal/model"
)

// TestNoPlaintextLeakEverywhere 在日志、审计接口、导出 JSON、错误响应与数据库文件中全文检索凭据明文，必须 0 命中。
func TestNoPlaintextLeakEverywhere(t *testing.T) {
	srv := startServer(t, serverOpts{
		InitialAdminPassword: testAdminPassword,
		RateLimitRPM:         60000,
		RateLimitBurst:       5000,
	})
	admin := newClient(t, srv.BaseURL, true)
	admin.mustLogin(testAdminPassword)
	sid := cookieValue(t, admin, "sid")
	suffix := randSuffix()
	svcName := "泄露扫描-QA-" + suffix
	svc := createTestService(t, admin, svcName, map[string]any{"notes": "用于扫描日志/审计/导出"})

	// 足够独特的随机凭据明文（id* 为第一值，secret* 为第二值）
	idKey := "qa-id-key-" + randomHex(16)
	secretKey := "qa-secret-key-" + randomHex(16)
	idBasic := "qa-id-basic-" + randomHex(16)
	secretBearer := "qa-secret-bearer-" + randomHex(16)
	secretBasic := "qa-secret-basic-" + randomHex(16) + "!@#$%^&*()"
	secretUpdated := "qa-secret-updated-" + randomHex(16)
	plainSecrets := []string{idKey, secretKey, idBasic, secretBearer, secretBasic, secretUpdated}

	credKey := admin.createCredential(svc.ID, map[string]any{"type": "key", "name": "Key 凭据", "secret": idKey, "secret2": secretKey, "notes": "k"})
	credBearer := admin.createCredential(svc.ID, map[string]any{"type": "bearer", "name": "Bearer 凭据", "secret2": secretBearer})
	credBasic := admin.createCredential(svc.ID, map[string]any{"type": "basic", "name": "Basic 凭据", "secret": idBasic, "secret2": secretBasic, "notes": "b"})

	// 管理端 reveal（明文只应出现在该响应体中）
	admin.revealCredential(credKey.ID).expect(t, 200)
	// 更新凭据明文后再 reveal
	admin.put(fmt.Sprintf("/api/v1/credentials/%d", credBearer.ID), map[string]any{
		"type": "bearer", "name": "Bearer 凭据", "secret2": secretUpdated, "notes": "",
	}).expect(t, 200)
	admin.revealCredential(credBearer.ID).expect(t, 200)

	// MCP：allow_cred_read=true 显式读取明文（明文只应出现在 MCP 响应中）
	tok, tokenPlain, _ := admin.createToken("qa-leak-agent-" + suffix)
	admin.patch(fmt.Sprintf("/api/v1/tokens/%d", tok.ID), map[string]any{"allow_cred_read": true}).expect(t, 200)
	cs := connectMCP(t, srv, tokenPlain, nil)
	out := decodeStructured[mcpGetAPIOut](t, callTool(t, cs, "get_api", map[string]any{"name": svcName}))
	if !out.PlaintextExposed {
		t.Fatalf("allow_cred_read=true 时 get_api 应返回明文（plaintext_exposed=true）")
	}
	matched := 0
	for _, c := range out.Service.Credentials {
		switch c.ID {
		case credKey.ID:
			if c.Value == idKey && c.Value2 == secretKey {
				matched++
			}
		case credBasic.ID:
			if c.Value == idBasic && c.Value2 == secretBasic {
				matched++
			}
		case credBearer.ID:
			if c.Value2 == secretUpdated {
				matched++
			}
		}
	}
	if matched != 3 {
		t.Fatalf("MCP get_api 应返回 3 条凭据的当前明文，实际匹配 %d 条", matched)
	}
	// search_apis 结果不含任何敏感值
	sRes := callTool(t, cs, "search_apis", map[string]any{"keyword": "泄露扫描"})
	assertNoSecrets(t, "search_apis 结果", toolResultText(sRes)+structuredJSON(t, sRes), secretKey, secretBearer, secretBasic, secretUpdated, tokenPlain, testAdminPassword, srv.MasterKey)

	// 错误响应中即使请求体带明文也不得回显
	errResp1 := admin.post(fmt.Sprintf("/api/v1/services/%d/credentials", svc.ID), map[string]any{"type": "oauth", "name": "坏类型", "secret": idKey, "secret2": secretKey})
	expectError(t, errResp1, 400, "VALIDATION_ERROR")
	assertNoSecrets(t, "错误响应（非法 type）", errResp1.text(), secretKey)

	past := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	errResp2 := admin.post(fmt.Sprintf("/api/v1/services/%d/credentials", svc.ID), map[string]any{"type": "key", "name": "已过期", "secret": idKey, "secret2": secretBearer, "expires_at": past})
	expectError(t, errResp2, 400, "VALIDATION_ERROR")
	assertNoSecrets(t, "错误响应（过期 expires_at）", errResp2.text(), secretBearer)

	errResp3 := admin.post(fmt.Sprintf("/api/v1/services/%d/credentials", svc.ID), map[string]any{"type": "key", "name": "未知字段", "secret": idKey, "secret2": secretBasic, "extra_field": 1})
	expectError(t, errResp3, 400, "VALIDATION_ERROR")
	assertNoSecrets(t, "错误响应（未知字段）", errResp3.text(), secretBasic)

	anon := newClient(t, srv.BaseURL, true)
	errResp4 := anon.login(secretKey)
	expectError(t, errResp4, 401, "UNAUTHORIZED")
	assertNoSecrets(t, "错误响应（登录失败）", errResp4.text(), secretKey)

	// ---- 导出 JSON（含密文凭据）----
	exp := admin.get("/api/v1/settings/export?include_credentials=true")
	exp.expect(t, 200)
	if !strings.Contains(exp.text(), "ciphertext") {
		t.Fatalf("含凭据导出应包含 ciphertext 字段（确保扫描对象正确）")
	}
	assertNoSecrets(t, "含凭据导出 JSON", exp.text(), plainSecrets...)
	expNoCred := admin.get("/api/v1/settings/export")
	expNoCred.expect(t, 200)
	assertNoSecrets(t, "不含凭据导出 JSON", expNoCred.text(), plainSecrets...)

	// ---- 审计接口（全量翻页）----
	auditRaw := auditRawAll(t, admin)
	if !strings.Contains(auditRaw, "credential.reveal") {
		t.Fatalf("审计接口响应异常（缺少 credential.reveal），无法完成扫描")
	}
	assertNoSecrets(t, "审计接口响应", auditRaw, plainSecrets...)
	assertNoSecrets(t, "审计接口响应（Token 明文）", auditRaw, tokenPlain)

	// ---- 服务日志全文 ----
	logText := srv.LogText()
	if len(logText) == 0 {
		t.Fatalf("服务日志为空，无法进行泄露扫描")
	}
	assertNoSecrets(t, "服务日志", logText, plainSecrets...)
	assertNoSecrets(t, "服务日志（Token 明文）", logText, tokenPlain)
	assertNoSecrets(t, "服务日志（管理员密码/主密钥/会话 Cookie）", logText, testAdminPassword, srv.MasterKey, sid)

	// ---- 数据库文件（含 WAL/SHM）----
	checkedFiles := 0
	for _, path := range []string{srv.DBPath, srv.DBPath + "-wal", srv.DBPath + "-shm"} {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		checkedFiles++
		text := string(b)
		for _, s := range plainSecrets {
			if strings.Contains(text, s) {
				t.Fatalf("数据库文件 %s 中出现凭据明文（前缀 %q）", filepath.Base(path), s[:minInt(len(s), 12)])
			}
		}
	}
	if checkedFiles == 0 {
		t.Fatalf("未能读取数据库文件 %s 进行明文扫描", srv.DBPath)
	}
}

// tamperBlob 直接打开 SQLite 文件，将指定行 BLOB 列的首字节取反（模拟密文/nonce 被篡改）。
func tamperBlob(t *testing.T, db *sql.DB, table, column string, id int64) {
	t.Helper()
	q := fmt.Sprintf("SELECT %s FROM %s WHERE id = ?", column, table)
	var blob []byte
	if err := db.QueryRow(q, id).Scan(&blob); err != nil {
		t.Fatalf("读取 %s.%s(id=%d) 失败: %v", table, column, id, err)
	}
	if len(blob) == 0 {
		t.Fatalf("%s.%s(id=%d) 为空，无法篡改", table, column, id)
	}
	blob[0] ^= 0xFF
	u := fmt.Sprintf("UPDATE %s SET %s = ? WHERE id = ?", table, column)
	res, err := db.Exec(u, blob, id)
	if err != nil {
		t.Fatalf("篡改 %s.%s(id=%d) 失败: %v", table, column, id, err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("篡改 %s.%s(id=%d) 应影响 1 行，实际 n=%d err=%v", table, column, id, n, err)
	}
}

// TestTamperedCiphertext 篡改数据库中任一密文/nonce 后：reveal 返回错误不崩溃，详情与 MCP 降级为 ****。
func TestTamperedCiphertext(t *testing.T) {
	srv := startServer(t, serverOpts{
		InitialAdminPassword: testAdminPassword,
		RateLimitRPM:         60000,
		RateLimitBurst:       5000,
	})
	admin := newClient(t, srv.BaseURL, true)
	admin.mustLogin(testAdminPassword)
	suffix := randSuffix()
	svcName := "篡改测试-QA-" + suffix
	svc := createTestService(t, admin, svcName, nil)
	id1 := "qa-id-tamper1-" + randomHex(12)
	secret1 := "qa-secret-tamper1-" + randomHex(12)
	secret2 := "qa-secret-tamper2-" + randomHex(12)
	secret3 := "qa-secret-tamper3-" + randomHex(12)
	cred1 := admin.createCredential(svc.ID, map[string]any{"type": "key", "name": "第二值密文被篡改", "secret": id1, "secret2": secret1})
	cred2 := admin.createCredential(svc.ID, map[string]any{"type": "bearer", "name": "第二值 nonce 被篡改", "secret2": secret2})
	cred3 := admin.createCredential(svc.ID, map[string]any{"type": "key", "name": "第一值密文被篡改", "secret": "qa-id-tamper3", "secret2": secret3})

	// 篡改前可正常 reveal
	r := admin.revealCredential(cred1.ID)
	r.expect(t, 200)
	var rv okResp
	r.decode(t, &rv)
	if rv.Value != id1 || rv.Value2 != secret1 {
		t.Fatalf("篡改前 reveal 应返回两个原明文")
	}

	// 直接打开数据库篡改密文 / nonce（同时覆盖第一值与第二值）
	db, err := sql.Open("sqlite", srv.DBPath)
	if err != nil {
		t.Fatalf("打开 SQLite 文件失败: %v", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA busy_timeout=5000"); err != nil {
		t.Fatalf("设置 busy_timeout 失败: %v", err)
	}
	tamperBlob(t, db, "credentials", "value2_ciphertext", cred1.ID)
	tamperBlob(t, db, "credentials", "value2_nonce", cred2.ID)
	tamperBlob(t, db, "credentials", "value1_ciphertext", cred3.ID)

	// reveal：500 DECRYPTION_FAILED，不崩溃、不泄露细节/明文
	for _, tc := range []struct {
		label   string
		id      int64
		secrets []string
	}{
		{"第二值密文篡改", cred1.ID, []string{id1, secret1}},
		{"第二值 nonce 篡改", cred2.ID, []string{secret2}},
		{"第一值密文篡改", cred3.ID, []string{secret3}},
	} {
		r := admin.revealCredential(tc.id)
		expectError(t, r, 500, "DECRYPTION_FAILED")
		assertNoSecrets(t, tc.label+" reveal 响应", r.text(), tc.secrets...)
		low := strings.ToLower(r.text())
		if strings.Contains(low, "ciphertext") || strings.Contains(low, "nonce") || strings.Contains(low, "gcm") {
			t.Fatalf("%s: 错误响应不应暴露加解密内部细节: %s", tc.label, r)
		}
	}

	// 服务详情：200，不报错，存在的脱敏值回退为 ****
	r = admin.get(fmt.Sprintf("/api/v1/services/%d", svc.ID))
	r.expect(t, 200)
	var detail model.Service
	r.decode(t, &detail)
	if len(detail.Credentials) != 3 {
		t.Fatalf("详情应含 3 条凭据，实际 %d", len(detail.Credentials))
	}
	for _, c := range detail.Credentials {
		if c.Masked != "" && c.Masked != "****" {
			t.Fatalf("解密失败时第一值脱敏应为 ****，实际 %q", c.Masked)
		}
		if c.Masked2 != "****" {
			t.Fatalf("解密失败时第二值脱敏应为 ****，实际 %q", c.Masked2)
		}
		if c.Value != "" || c.Value2 != "" {
			t.Fatalf("详情不应包含明文: %+v", c)
		}
	}
	// 进程未崩溃，探针正常
	admin.get("/healthz").expect(t, 200)
	admin.get("/readyz").expect(t, 200)

	// MCP get_api（allow_cred_read=true）：plaintext_exposed=false，无明文
	tok, tokenPlain, _ := admin.createToken("篡改读取-QA-" + suffix)
	admin.patch(fmt.Sprintf("/api/v1/tokens/%d", tok.ID), map[string]any{"allow_cred_read": true}).expect(t, 200)
	cs := connectMCP(t, srv, tokenPlain, nil)
	out := decodeStructured[mcpGetAPIOut](t, callTool(t, cs, "get_api", map[string]any{"name": svcName}))
	if out.PlaintextExposed {
		t.Fatalf("凭据全部解密失败时 plaintext_exposed 应为 false")
	}
	if len(out.Service.Credentials) != 3 {
		t.Fatalf("get_api 应返回 3 条凭据，实际 %d", len(out.Service.Credentials))
	}
	for _, c := range out.Service.Credentials {
		if c.Value != "" || c.Value2 != "" {
			t.Fatalf("解密失败时不应返回明文: %+v", c)
		}
		if c.Masked2 != "****" {
			t.Fatalf("解密失败时第二值脱敏应为 ****，实际 %q", c.Masked2)
		}
	}

	// 解密失败不影响其他写操作
	createTestService(t, admin, "篡改后仍可用-QA-"+suffix, nil)

	// 失败的 reveal 应留审计（status=error）且不含明文
	revealLogs := fetchAllAudit(t, admin, "action=credential.reveal&page_size=100")
	foundErr := false
	for _, l := range revealLogs {
		if l.Status == "error" {
			foundErr = true
		}
	}
	if !foundErr {
		t.Fatalf("解密失败的 reveal 应留下 status=error 的 credential.reveal 审计")
	}
	assertNoSecrets(t, "审计接口响应", auditRawAll(t, admin), id1, secret1, secret2, secret3)
	assertNoSecrets(t, "服务日志", srv.LogText(), id1, secret1, secret2, secret3, tokenPlain)
}

// TestStartupMasterKeyValidation 验证主密钥缺失/非法时进程快速失败退出且日志不打印密钥，以及 keygen/version 子命令。
func TestStartupMasterKeyValidation(t *testing.T) {
	bin := testBinary(t)

	runQuick := func(t *testing.T, name string, envExtra []string) (string, error) {
		t.Helper()
		dir := t.TempDir()
		port := freePort(t)
		env := append(baseEnv(),
			fmt.Sprintf("APIVAULT_LISTEN_ADDR=127.0.0.1:%d", port),
			"APIVAULT_DATA_DIR="+dir,
			"APIVAULT_DB_PATH="+filepath.Join(dir, "apivault.db"),
		)
		env = append(env, envExtra...)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, "serve")
		cmd.Dir = dir
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if ctx.Err() != nil {
			t.Fatalf("%s: 进程未在 15 秒内退出（期望启动校验失败快速退出），输出：\n%s", name, truncateStr(string(out), 800))
		}
		return string(out), err
	}

	badB64 := "!!!not-base64-qa-key!!!"
	shortKey := base64.StdEncoding.EncodeToString([]byte("qa-short-16byte!"))
	longKey := base64.StdEncoding.EncodeToString(randomBytes(48))
	cases := []struct {
		name    string
		env     []string
		secrets []string // 不得出现在进程输出中
	}{
		{"缺失主密钥", nil, nil},
		{"主密钥为空", []string{"APIVAULT_MASTER_KEY="}, nil},
		{"主密钥非法 base64", []string{"APIVAULT_MASTER_KEY=" + badB64}, []string{badB64}},
		{"主密钥长度 16 字节", []string{"APIVAULT_MASTER_KEY=" + shortKey}, []string{shortKey}},
		{"主密钥长度 48 字节", []string{"APIVAULT_MASTER_KEY=" + longKey}, []string{longKey}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := runQuick(t, tc.name, tc.env)
			if err == nil {
				t.Fatalf("%s: 期望进程以非零退出码失败，实际成功退出：\n%s", tc.name, truncateStr(out, 600))
			}
			if strings.TrimSpace(out) == "" {
				t.Fatalf("%s: 启动失败时应输出可读错误说明，实际输出为空", tc.name)
			}
			for _, s := range tc.secrets {
				if s != "" && strings.Contains(out, s) {
					t.Fatalf("%s: 启动输出不得打印主密钥值", tc.name)
				}
			}
		})
	}

	t.Run("keygen 生成合法主密钥并可启动", func(t *testing.T) {
		out, err := exec.Command(bin, "keygen").Output()
		if err != nil {
			t.Fatalf("keygen 执行失败: %v", err)
		}
		line := strings.TrimSpace(string(out))
		if strings.ContainsAny(line, "\r\n") {
			t.Fatalf("keygen 应仅输出一行主密钥，实际: %q", line)
		}
		raw, derr := base64.StdEncoding.DecodeString(line)
		if derr != nil || len(raw) != 32 {
			t.Fatalf("keygen 输出应为 base64(32 字节)，实际 %q（decode err=%v, len=%d）", line, derr, len(raw))
		}
		out2, err := exec.Command(bin, "keygen").Output()
		if err != nil {
			t.Fatalf("keygen 第二次执行失败: %v", err)
		}
		if strings.TrimSpace(string(out2)) == line {
			t.Fatalf("keygen 两次输出不应相同")
		}
		// 用 keygen 生成的主密钥可正常启动服务
		srv := startServer(t, serverOpts{MasterKey: line, InitialAdminPassword: testAdminPassword})
		anon := newClient(t, srv.BaseURL, true)
		anon.get("/healthz").expect(t, 200)
	})

	t.Run("version 子命令", func(t *testing.T) {
		out, err := exec.Command(bin, "version").CombinedOutput()
		if err != nil {
			t.Fatalf("version 执行失败: %v\n%s", err, out)
		}
		line := strings.TrimSpace(string(out))
		if !strings.HasPrefix(line, "apivault ") {
			t.Fatalf("version 输出应以 \"apivault \" 开头，实际 %q", line)
		}
	})
}

// TestCrossInstanceImportEncryption 验证携带密文的导出导入：同主密钥可还原明文，不同主密钥不崩溃且返回 DECRYPTION_FAILED。
func TestCrossInstanceImportEncryption(t *testing.T) {
	keyA := newMasterKey()
	keyC := newMasterKey()
	suffix := randSuffix()
	svcName := "跨实例-QA-" + suffix
	idCross := "qa-id-cross-" + randomHex(14)
	secret := "qa-secret-cross-" + randomHex(14)

	// 实例 A：创建数据并导出（含密文凭据）
	srvA := startServer(t, serverOpts{MasterKey: keyA, InitialAdminPassword: testAdminPassword})
	a := newClient(t, srvA.BaseURL, true)
	a.mustLogin(testAdminPassword)
	svcA := createTestService(t, a, svcName, map[string]any{"tags": []string{"跨实例"}})
	credA := a.createCredential(svcA.ID, map[string]any{"type": "key", "name": "跨实例凭据", "secret": idCross, "secret2": secret})
	rr := a.revealCredential(credA.ID)
	rr.expect(t, 200)
	var rv okResp
	rr.decode(t, &rv)
	if rv.Value != idCross || rv.Value2 != secret {
		t.Fatalf("实例A reveal 应返回两个原明文")
	}
	exp := a.get("/api/v1/settings/export?include_credentials=true")
	exp.expect(t, 200)
	assertNoSecrets(t, "实例A 导出", exp.text(), idCross, secret, keyA)
	exportJSON := append([]byte(nil), exp.Body...)

	cases := []struct {
		name      string
		masterKey string
		wantValue bool
	}{
		{"同主密钥导入后可解密", keyA, true},
		{"不同主密钥导入不崩溃", keyC, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := startServer(t, serverOpts{MasterKey: tc.masterKey, InitialAdminPassword: testAdminPassword})
			c := newClient(t, srv.BaseURL, true)
			c.mustLogin(testAdminPassword)

			r := c.post("/api/v1/settings/import", exportJSON)
			r.expect(t, 200)
			var res struct {
				Services    int `json:"services"`
				Endpoints   int `json:"endpoints"`
				Credentials int `json:"credentials"`
			}
			r.decode(t, &res)
			if res.Services != 1 || res.Credentials != 1 {
				t.Fatalf("导入计数不符: %+v", res)
			}

			var lr listResp[model.Service]
			c.get("/api/v1/services?q="+queryEscape(svcName)).expect(t, 200).decode(t, &lr)
			if lr.Total != 1 {
				t.Fatalf("导入后应能按名称查到服务 %q，实际 total=%d", svcName, lr.Total)
			}
			detail := getServiceDetail(t, c, lr.Items[0].ID)
			if len(detail.Credentials) != 1 {
				t.Fatalf("导入后应含 1 条凭据，实际 %d", len(detail.Credentials))
			}
			credID := detail.Credentials[0].ID

			if tc.wantValue {
				if detail.Credentials[0].Masked != maskSecret(idCross) || detail.Credentials[0].Masked2 != maskSecret(secret) {
					t.Fatalf("同主密钥导入后双值脱敏不符: %+v", detail.Credentials[0])
				}
				rv := c.revealCredential(credID)
				rv.expect(t, 200)
				var out okResp
				rv.decode(t, &out)
				if out.Value != idCross || out.Value2 != secret {
					t.Fatalf("同主密钥跨实例导入后 reveal 应还原两个明文")
				}
			} else {
				if detail.Credentials[0].Masked2 != "****" {
					t.Fatalf("主密钥不匹配时 masked2 应为 ****，实际 %q", detail.Credentials[0].Masked2)
				}
				rv := c.revealCredential(credID)
				expectError(t, rv, 500, "DECRYPTION_FAILED")
				assertNoSecrets(t, "主密钥不匹配 reveal 响应", rv.text(), idCross, secret)
				// 进程与接口仍正常
				c.get("/healthz").expect(t, 200)
				c.get("/readyz").expect(t, 200)
				createTestService(t, c, "不匹配后仍可用-QA-"+suffix, nil)
				assertNoSecrets(t, "实例C 审计", auditRawAll(t, c), idCross, secret)
			}
			assertNoSecrets(t, "导入实例日志", srv.LogText(), idCross, secret, tc.masterKey)
		})
	}
	assertNoSecrets(t, "实例A 日志", srvA.LogText(), idCross, secret, keyA)
}

// TestBackupSubcommand 验证 apivault backup --out <path> 生成一致的 SQLite 快照。
func TestBackupSubcommand(t *testing.T) {
	bin := testBinary(t)
	dataDir := t.TempDir()
	srv := startServer(t, serverOpts{
		InitialAdminPassword: testAdminPassword,
		DataDir:              dataDir,
	})
	admin := newClient(t, srv.BaseURL, true)
	admin.mustLogin(testAdminPassword)
	createTestService(t, admin, "备份测试-QA-"+randSuffix(), nil)
	admin.get("/healthz").expect(t, 200)
	// 停止服务后再执行离线备份，保证 WAL 已落盘
	srv.Stop()

	outPath := filepath.Join(t.TempDir(), "backup-qa.db")
	env := append(baseEnv(),
		"APIVAULT_DATA_DIR="+dataDir,
		"APIVAULT_DB_PATH="+srv.DBPath,
		"APIVAULT_MASTER_KEY="+srv.MasterKey,
	)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "backup", "--out", outPath)
	cmd.Dir = dataDir
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("backup 子命令失败: %v\n输出: %s", err, truncateStr(string(out), 600))
	}
	info, err := os.Stat(outPath)
	if err != nil || info.Size() == 0 {
		t.Fatalf("备份文件未生成或为空: %v", err)
	}
	head := make([]byte, 16)
	f, err := os.Open(outPath)
	if err != nil {
		t.Fatalf("打开备份文件失败: %v", err)
	}
	if _, err := f.Read(head); err != nil {
		_ = f.Close()
		t.Fatalf("读取备份文件头失败: %v", err)
	}
	_ = f.Close()
	if string(head) != "SQLite format 3\x00" {
		t.Fatalf("备份文件不是 SQLite 数据库（文件头不符）")
	}
	db, err := sql.Open("sqlite", outPath)
	if err != nil {
		t.Fatalf("打开备份数据库失败: %v", err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM services").Scan(&n); err != nil {
		t.Fatalf("查询备份数据库失败: %v", err)
	}
	if n != 1 {
		t.Fatalf("备份数据库应含 1 个服务，实际 %d", n)
	}
}

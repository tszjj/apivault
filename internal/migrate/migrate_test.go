package migrate

import (
	"strings"
	"testing"
)

func TestAllMigrations(t *testing.T) {
	all, err := All()
	if err != nil {
		t.Fatalf("All: %v", err)
	}
	if len(all) == 0 {
		t.Fatal("应至少包含一个迁移")
	}
	if all[0].Version != 1 || all[0].Name != "0001_init.sql" {
		t.Fatalf("首个迁移异常: %+v", all[0])
	}
	latest, err := Latest()
	if err != nil {
		t.Fatalf("Latest: %v", err)
	}
	if latest != all[len(all)-1].Version {
		t.Fatalf("Latest=%d，期望 %d", latest, all[len(all)-1].Version)
	}
	for i, m := range all {
		if m.Version != i+1 {
			t.Fatalf("迁移版本不连续: %d at %d", m.Version, i)
		}
		if strings.TrimSpace(m.SQL) == "" {
			t.Fatalf("迁移 %s 内容为空", m.Name)
		}
	}
}

func TestTwoValuesMigrationSQL(t *testing.T) {
	all, err := All()
	if err != nil {
		t.Fatalf("All: %v", err)
	}
	if len(all) < 2 || all[1].Name != "0002_credential_two_values.sql" {
		t.Fatalf("第二迁移异常: %+v", all)
	}
	sql := all[1].SQL
	for _, want := range []string{
		"RENAME COLUMN ciphertext TO value2_ciphertext",
		"RENAME COLUMN nonce TO value2_nonce",
		"ADD COLUMN value1_ciphertext BLOB",
		"ADD COLUMN value1_nonce BLOB",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("0002 迁移缺少片段: %q", want)
		}
	}
}

func TestInitMigrationDDL(t *testing.T) {
	all, err := All()
	if err != nil {
		t.Fatalf("All: %v", err)
	}
	sql := all[0].SQL
	for _, want := range []string{
		"CREATE TABLE schema_migrations",
		"CREATE TABLE services",
		"name_key     TEXT NOT NULL UNIQUE",
		"CREATE TABLE service_tags",
		"REFERENCES services(id) ON DELETE CASCADE",
		"CREATE TABLE endpoints",
		"CHECK (method IN ('GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS'))",
		"UNIQUE (service_id, method, url)",
		"CREATE TABLE credentials",
		"CHECK (type IN ('key','bearer','basic'))",
		"ciphertext  BLOB NOT NULL",
		"nonce       BLOB NOT NULL",
		"key_version INTEGER NOT NULL DEFAULT 1",
		"CREATE TABLE mcp_tokens",
		"token_prefix     TEXT NOT NULL UNIQUE",
		"token_hash       BLOB NOT NULL",
		"allow_cred_read  INTEGER NOT NULL DEFAULT 0",
		"allow_cred_write INTEGER NOT NULL DEFAULT 0",
		"revoked_at       TEXT",
		"CREATE TABLE audit_logs",
		"CHECK (source_type IN ('admin','mcp','system'))",
		"status      TEXT NOT NULL DEFAULT 'ok'",
		"duration_ms INTEGER NOT NULL DEFAULT 0",
		"request_id  TEXT NOT NULL DEFAULT ''",
		"CREATE TABLE sessions",
		"id_hash      TEXT PRIMARY KEY",
		"CREATE TABLE settings",
		"CREATE INDEX idx_service_tags_tag",
		"CREATE INDEX idx_endpoints_service",
		"CREATE INDEX idx_credentials_service",
		"CREATE INDEX idx_credentials_expires",
		"CREATE INDEX idx_audit_ts",
		"CREATE INDEX idx_audit_source",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("0001_init.sql 缺少片段: %q", want)
		}
	}
}

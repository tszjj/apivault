package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func TestGenerateAndParseMasterKey(t *testing.T) {
	k1, err := GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	raw, err := ParseMasterKey(k1)
	if err != nil {
		t.Fatalf("ParseMasterKey: %v", err)
	}
	if len(raw) != MasterKeySize {
		t.Fatalf("主密钥长度=%d，期望 %d", len(raw), MasterKeySize)
	}
	if raw2, err := ParseMasterKey("  " + k1 + "\n"); err != nil || !bytes.Equal(raw, raw2) {
		t.Fatalf("带空白的合法主密钥应可解析: %v", err)
	}
	k2, err := GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	if k1 == k2 {
		t.Fatal("两次生成的主密钥不应相同")
	}

	if _, err := ParseMasterKey(""); err == nil {
		t.Fatal("空主密钥应报错")
	}
	if _, err := ParseMasterKey("not-base64!!!"); err == nil {
		t.Fatal("非法 base64 应报错")
	}
	short := base64.StdEncoding.EncodeToString(make([]byte, 16))
	if _, err := ParseMasterKey(short); err == nil {
		t.Fatal("长度不足 32 字节应报错")
	}
	long := base64.StdEncoding.EncodeToString(make([]byte, 33))
	if _, err := ParseMasterKey(long); err == nil {
		t.Fatal("长度超过 32 字节应报错")
	}
	if _, err := NewCipher(make([]byte, 16)); err == nil {
		t.Fatal("NewCipher 应拒绝非 32 字节密钥")
	}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, MasterKeySize)
	c, err := NewCipher(key)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	plain := "sk-test-中文-secret-1234567890"
	ct, nonce, err := c.Encrypt(1, 2, 1, plain)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if len(nonce) != NonceSize {
		t.Fatalf("nonce 长度=%d，期望 %d", len(nonce), NonceSize)
	}
	if len(ct) != len(plain)+16 {
		t.Fatalf("密文长度=%d，期望 %d", len(ct), len(plain)+16)
	}
	if bytes.Contains(ct, []byte("secret")) {
		t.Fatal("密文不应包含明文片段")
	}
	// AAD 不绑定自增 id：不同 id 也可解密
	got, err := c.Decrypt(999, 888, 1, ct, nonce)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if got != plain {
		t.Fatalf("解密结果=%q，期望 %q", got, plain)
	}
	// 空明文往返
	ct0, nonce0, err := c.Encrypt(0, 0, 1, "")
	if err != nil {
		t.Fatalf("Encrypt empty: %v", err)
	}
	if got0, err := c.Decrypt(0, 0, 1, ct0, nonce0); err != nil || got0 != "" {
		t.Fatalf("空明文解密失败: %q, %v", got0, err)
	}
}

func TestDecryptTamperFailures(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, MasterKeySize)
	c, _ := NewCipher(key)
	plain := "my-secret-value"
	ct, nonce, err := c.Encrypt(1, 1, 1, plain)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	// keyVersion 篡改（AAD 变化）
	if _, err := c.Decrypt(1, 1, 2, ct, nonce); err == nil {
		t.Fatal("keyVersion 不一致应解密失败")
	}
	if _, err := c.Decrypt(1, 1, 0, ct, nonce); err == nil {
		t.Fatal("keyVersion=0 应解密失败")
	}
	// 密文篡改
	ctBad := append([]byte(nil), ct...)
	ctBad[0] ^= 0x01
	if _, err := c.Decrypt(1, 1, 1, ctBad, nonce); err == nil {
		t.Fatal("密文篡改应解密失败")
	}
	ctBad[len(ctBad)-1] ^= 0x01
	if _, err := c.Decrypt(1, 1, 1, ctBad, nonce); err == nil {
		t.Fatal("认证标签篡改应解密失败")
	}
	// nonce 篡改
	nonceBad := append([]byte(nil), nonce...)
	nonceBad[0] ^= 0x01
	if _, err := c.Decrypt(1, 1, 1, ct, nonceBad); err == nil {
		t.Fatal("nonce 篡改应解密失败")
	}
	// nonce 长度错误
	if _, err := c.Decrypt(1, 1, 1, ct, nonce[:8]); err == nil {
		t.Fatal("nonce 长度错误应解密失败")
	}
	// 过短密文
	if _, err := c.Decrypt(1, 1, 1, []byte{1, 2, 3}, nonce); err == nil {
		t.Fatal("过短密文应解密失败")
	}
	// 错误主密钥
	other, _ := NewCipher(bytes.Repeat([]byte{0x43}, MasterKeySize))
	if _, err := other.Decrypt(1, 1, 1, ct, nonce); err == nil {
		t.Fatal("错误主密钥应解密失败")
	}
	// keyVersion 超范围
	if _, _, err := c.Encrypt(1, 1, 256, plain); err == nil {
		t.Fatal("keyVersion 超范围应报错")
	}
}

func TestEncryptNonceRandomness(t *testing.T) {
	c, _ := NewCipher(bytes.Repeat([]byte{0x42}, MasterKeySize))
	seen := make(map[string]bool)
	for i := 0; i < 20; i++ {
		ct, nonce, err := c.Encrypt(1, 1, 1, "same-plaintext")
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		k := string(nonce)
		if seen[k] {
			t.Fatal("nonce 出现重复")
		}
		seen[k] = true
		if len(ct) == 0 {
			t.Fatal("密文为空")
		}
	}
}

func TestGenerateToken(t *testing.T) {
	prefix, token, hash, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	if !strings.HasPrefix(token, TokenScheme) {
		t.Fatalf("token 应以 %q 开头: %q", TokenScheme, token)
	}
	if len(prefix) != TokenPrefixLen || prefix != token[:TokenPrefixLen] {
		t.Fatalf("prefix=%q 应为 token 前 %d 字符", prefix, TokenPrefixLen)
	}
	// "avt_" + base64url(32B) = 4 + 43 = 47
	if len(token) != 47 {
		t.Fatalf("token 长度=%d，期望 47", len(token))
	}
	if !bytes.Equal(hash, HashToken(token)) {
		t.Fatal("hash 应等于 SHA-256(token)")
	}
	if len(hash) != 32 {
		t.Fatalf("hash 长度=%d，期望 32", len(hash))
	}
	prefix2, token2, hash2, _ := GenerateToken()
	if token == token2 || prefix == prefix2 || bytes.Equal(hash, hash2) {
		t.Fatal("两次生成的 Token 不应相同")
	}
}

func TestGenerateCookieToken(t *testing.T) {
	token, hashHex, err := GenerateCookieToken()
	if err != nil {
		t.Fatalf("GenerateCookieToken: %v", err)
	}
	if len(token) != 43 {
		t.Fatalf("cookie token 长度=%d，期望 43", len(token))
	}
	if len(hashHex) != 64 {
		t.Fatalf("hashHex 长度=%d，期望 64", len(hashHex))
	}
	if _, err := hex.DecodeString(hashHex); err != nil {
		t.Fatalf("hashHex 应为十六进制: %v", err)
	}
	if HashCookie(token) != hashHex {
		t.Fatal("HashCookie 应等于 hex(SHA-256(token))")
	}
	token2, _, _ := GenerateCookieToken()
	if token == token2 {
		t.Fatal("两次生成的 Cookie Token 不应相同")
	}
}

func TestHashAndVerifyPassword(t *testing.T) {
	phc, err := HashPassword("Str0ngPassw0rd!")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(phc, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("PHC 格式不符: %q", phc)
	}
	parts := strings.Split(phc, "$")
	if len(parts) != 6 {
		t.Fatalf("PHC 段数=%d，期望 6", len(parts))
	}
	if len(parts[4]) != 22 || len(parts[5]) != 43 {
		t.Fatalf("salt/hash base64 长度异常: %d/%d", len(parts[4]), len(parts[5]))
	}
	ok, err := VerifyPassword(phc, "Str0ngPassw0rd!")
	if err != nil || !ok {
		t.Fatalf("正确密码校验失败: ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword(phc, "Str0ngPassw0rd?")
	if err != nil || ok {
		t.Fatalf("错误密码不应通过: ok=%v err=%v", ok, err)
	}
	phc2, _ := HashPassword("Str0ngPassw0rd!")
	if phc == phc2 {
		t.Fatal("同一密码两次哈希应使用不同盐")
	}
	// 格式非法
	for _, bad := range []string{
		"",
		"plain",
		"$argon2i$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA",
		"$argon2id$v=18$m=65536,t=3,p=2$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=65536,t=3$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=65536,t=3,p=2$!!!$aGFzaA",
		"$argon2id$v=19$m=1,t=3,p=2$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=65536,t=3,p=2$c2FsdA$!!!",
	} {
		if _, err := VerifyPassword(bad, "x"); err == nil {
			t.Fatalf("非法 PHC 应报错: %q", bad)
		}
	}
}

func TestMaskSecret(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"", "****"},
		{"a", "****"},
		{"12345678", "****"},
		{"123456789", "123****6789"},
		{"sk-live-1234567890", "sk-****7890"},
		{"中文密钥中文密钥中文", "中文密****密钥中文"},
		{"abcdefghijkl", "abc****ijkl"},
	}
	for _, c := range cases {
		if got := MaskSecret(c.in); got != c.want {
			t.Errorf("MaskSecret(%q)=%q，期望 %q", c.in, got, c.want)
		}
	}
}

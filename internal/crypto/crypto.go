// Package crypto 提供主密钥解析、凭据 AES-256-GCM 加解密、Token 生成与哈希、
// 管理员密码 argon2id 哈希与校验、凭据脱敏等密码学辅助能力。
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	// MasterKeySize 主密钥字节长度（AES-256）。
	MasterKeySize = 32
	// NonceSize GCM nonce 字节长度。
	NonceSize = 12
	// TokenPrefixLen MCP Token 前缀长度（明文前 8 个字符）。
	TokenPrefixLen = 8
	// TokenScheme MCP Token 固定前缀。
	TokenScheme = "avt_"

	credentialAADPrefix = "apivault:credential:v1"

	argonMemory  = 64 * 1024 // 64 MiB
	argonTime    = 3
	argonThreads = 2
	argonSaltLen = 16
	argonKeyLen  = 32
)

// GenerateMasterKey 生成 base64 编码的 32 字节随机主密钥。
func GenerateMasterKey() (string, error) {
	buf := make([]byte, MasterKeySize)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("生成主密钥随机数失败: %w", err)
	}
	return base64.StdEncoding.EncodeToString(buf), nil
}

// ParseMasterKey 解析 base64 主密钥，解码后必须恰为 32 字节。
// 返回的错误信息不会包含主密钥原文。
func ParseMasterKey(b64 string) ([]byte, error) {
	s := strings.TrimSpace(b64)
	if s == "" {
		return nil, errors.New("主密钥未配置")
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		// 兼容未填充的 base64 变体
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
		if err != nil {
			return nil, errors.New("主密钥不是合法的 base64 编码")
		}
	}
	if len(raw) != MasterKeySize {
		return nil, fmt.Errorf("主密钥解码后必须为 %d 字节，当前为 %d 字节", MasterKeySize, len(raw))
	}
	return raw, nil
}

// Cipher 封装 AES-256-GCM 凭据加解密器。
type Cipher struct {
	aead cipher.AEAD
}

// NewCipher 使用 32 字节主密钥构造 AES-256-GCM 加解密器。
func NewCipher(masterKey []byte) (*Cipher, error) {
	if len(masterKey) != MasterKeySize {
		return nil, fmt.Errorf("主密钥必须为 %d 字节，当前为 %d 字节", MasterKeySize, len(masterKey))
	}
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, fmt.Errorf("初始化 AES 失败: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("初始化 GCM 失败: %w", err)
	}
	return &Cipher{aead: aead}, nil
}

// credentialAAD 构造 AAD："apivault:credential:v1" || byte(keyVersion)。
// 不绑定自增 id，确保携带密文的 JSON 导出/导入到同主密钥的另一实例后仍可解密。
func credentialAAD(keyVersion int) ([]byte, error) {
	if keyVersion < 0 || keyVersion > 255 {
		return nil, errors.New("密钥版本超出范围")
	}
	aad := make([]byte, 0, len(credentialAADPrefix)+1)
	aad = append(aad, credentialAADPrefix...)
	aad = append(aad, byte(keyVersion))
	return aad, nil
}

// Encrypt 使用随机 12 字节 nonce 加密凭据明文。
// serviceID 与 credentialID 仅为接口占位，不参与 AAD 绑定。
func (c *Cipher) Encrypt(serviceID, credentialID int64, keyVersion int, plaintext string) (ciphertext, nonce []byte, err error) {
	if c == nil || c.aead == nil {
		return nil, nil, errors.New("加密器未初始化")
	}
	_, _ = serviceID, credentialID
	aad, err := credentialAAD(keyVersion)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, fmt.Errorf("生成 nonce 失败: %w", err)
	}
	ciphertext = c.aead.Seal(nil, nonce, []byte(plaintext), aad)
	return ciphertext, nonce, nil
}

// Decrypt 解密凭据密文。任何篡改（密文、nonce、keyVersion）都会导致失败。
func (c *Cipher) Decrypt(serviceID, credentialID int64, keyVersion int, ciphertext, nonce []byte) (string, error) {
	if c == nil || c.aead == nil {
		return "", errors.New("加密器未初始化")
	}
	_, _ = serviceID, credentialID
	aad, err := credentialAAD(keyVersion)
	if err != nil {
		return "", errors.New("凭据解密失败")
	}
	if len(nonce) != c.aead.NonceSize() {
		return "", errors.New("凭据解密失败")
	}
	if len(ciphertext) < c.aead.Overhead() {
		return "", errors.New("凭据解密失败")
	}
	plain, err := c.aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return "", errors.New("凭据解密失败")
	}
	return string(plain), nil
}

// HashToken 计算 MCP Token 的 SHA-256 摘要。
func HashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	out := make([]byte, len(sum))
	copy(out, sum[:])
	return out
}

// GenerateToken 生成 MCP Token：token = "avt_" + base64.RawURLEncoding(32 随机字节)，
// prefix 为 token 前 8 个字符，hash = SHA-256(token)。
func GenerateToken() (prefix, token string, hash []byte, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", nil, fmt.Errorf("生成 Token 随机数失败: %w", err)
	}
	token = TokenScheme + base64.RawURLEncoding.EncodeToString(buf)
	if len(token) < TokenPrefixLen {
		return "", "", nil, errors.New("Token 生成异常")
	}
	prefix = token[:TokenPrefixLen]
	hash = HashToken(token)
	return prefix, token, hash, nil
}

// HashCookie 计算会话 Cookie 值的 SHA-256 十六进制摘要。
func HashCookie(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// GenerateCookieToken 生成会话 Cookie 随机 token（32 字节 base64url）及其 SHA-256 十六进制摘要。
func GenerateCookieToken() (token, hashHex string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("生成会话随机数失败: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(buf)
	return token, HashCookie(token), nil
}

// HashPassword 生成 argon2id PHC 标准格式哈希：
// $argon2id$v=19$m=65536,t=3,p=2$<salt>$<hash>（base64 RawStdEncoding）。
func HashPassword(password string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("生成密码盐失败: %w", err)
	}
	key := argon2IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyPassword 校验密码与 PHC 格式 argon2id 哈希是否匹配，使用常量时间比较。
// 哈希格式非法时返回错误。
func VerifyPassword(phc, password string) (bool, error) {
	parts := strings.Split(phc, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, errors.New("密码哈希格式无效")
	}
	if parts[2] != "v=19" {
		return false, errors.New("不支持的 argon2 版本")
	}
	mem, iterations, parallelism, err := parseArgonParams(parts[3])
	if err != nil {
		return false, err
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return false, errors.New("密码哈希盐值无效")
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expected) < 16 || len(expected) > 128 {
		return false, errors.New("密码哈希摘要无效")
	}
	derived := argon2IDKey([]byte(password), salt, iterations, mem, parallelism, uint32(len(expected)))
	return subtle.ConstantTimeCompare(derived, expected) == 1, nil
}

// parseArgonParams 解析 "m=65536,t=3,p=2"，并做合理范围约束防止资源耗尽。
func parseArgonParams(s string) (mem, iterations uint32, parallelism uint8, err error) {
	kv := strings.Split(s, ",")
	if len(kv) != 3 {
		return 0, 0, 0, errors.New("密码哈希参数格式无效")
	}
	var m, t, p uint64
	for _, item := range kv {
		idx := strings.IndexByte(item, '=')
		if idx <= 0 {
			return 0, 0, 0, errors.New("密码哈希参数格式无效")
		}
		key, val := item[:idx], item[idx+1:]
		n, perr := strconv.ParseUint(val, 10, 32)
		if perr != nil {
			return 0, 0, 0, errors.New("密码哈希参数格式无效")
		}
		switch key {
		case "m":
			m = n
		case "t":
			t = n
		case "p":
			p = n
		default:
			return 0, 0, 0, errors.New("密码哈希参数格式无效")
		}
	}
	if m < 8 || m > 1024*1024 || t < 1 || t > 32 || p < 1 || p > 64 {
		return 0, 0, 0, errors.New("密码哈希参数超出允许范围")
	}
	return uint32(m), uint32(t), uint8(p), nil
}

// MaskSecret 对凭据明文脱敏：rune 数 <= 8 返回 "****"，否则 前3 + "****" + 后4。
func MaskSecret(plain string) string {
	runes := []rune(plain)
	if len(runes) <= 8 {
		return "****"
	}
	return string(runes[:3]) + "****" + string(runes[len(runes)-4:])
}

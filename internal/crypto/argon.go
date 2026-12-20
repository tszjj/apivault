package crypto

import "golang.org/x/crypto/argon2"

// argon2IDKey 封装 argon2.IDKey，便于集中管理参数类型转换。
func argon2IDKey(password, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte {
	return argon2.IDKey(password, salt, time, memory, threads, keyLen)
}

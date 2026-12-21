-- 0002_credential_two_values: 凭据从单值升级为双值。
-- 旧的单值密文/nonce 原样成为第二个值（secret2），第一值（secret）暂为空。

ALTER TABLE credentials RENAME COLUMN ciphertext TO value2_ciphertext;
ALTER TABLE credentials RENAME COLUMN nonce TO value2_nonce;

ALTER TABLE credentials ADD COLUMN value1_ciphertext BLOB;
ALTER TABLE credentials ADD COLUMN value1_nonce BLOB;

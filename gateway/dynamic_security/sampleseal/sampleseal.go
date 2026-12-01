// Package sampleseal 提供敏感数据样本的非对称混合密封（P-256 ECDH + HKDF-SHA256 + AES-256-GCM）。
// 网关仅持有接收方公钥，仅能密封（Seal）；管理面独立保管私钥并负责按需单条解封（Open）。
// 本包零外部依赖，仅使用 Go 标准库。
package sampleseal

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	// Prefix 密文样本固定版本前缀。
	Prefix = "seal_v1:"
	// MaxPlaintextBytes 密封前明文 UTF-8 字节上限（按 rune 边界安全截断）。
	MaxPlaintextBytes = 512
	// MaxSealedLen 完整密文样本字符串最大长度（字符数/字节数）。
	MaxSealedLen = 2048
	// HKDFInfo 独立域分离上下文，绝不与 PCAP 证据或响应脱敏密钥共用。
	HKDFInfo = "jiuzhang-wdsp-sensitive-sample-v1"
	// MaxStructuredPathLen 与服务端 api_sensitive_fields.structured_path 列宽一致。
	MaxStructuredPathLen = 512

	aadPrefix          = "seal_v1\x00"
	maxKIDLen          = 32
	p256PublicKeySize  = 65
	p256PrivateKeySize = 32
	gcmNonceSize       = 12
	gcmTagSize         = 16
	minSealedBlobSize  = p256PublicKeySize + gcmNonceSize + gcmTagSize + 2 // 至少包含 "{}"
)

// KeyPair P-256 密封密钥对（仅管理面持有 PrivateKeyB64，绝不下发网关）。
type KeyPair struct {
	KID           string `json:"kid"`
	PublicKeyB64  string `json:"public_key_b64"`
	PrivateKeyB64 string `json:"private_key_b64"`
}

// PublicKeyConfig 下发给网关的公钥配置（不含任何私钥材料）。
type PublicKeyConfig struct {
	KID          string `json:"kid"`
	PublicKeyB64 string `json:"public_key_b64"`
}

// SealedPayload 加密载荷明文结构（v 为原值，t 为是否因长度封顶而截断）。
type SealedPayload struct {
	Value     string `json:"v"`
	Truncated bool   `json:"t,omitempty"`
}

// Sealer 网关侧只写密封器（仅含公钥，无法解密）。
type Sealer struct {
	kid       string
	publicKey *ecdh.PublicKey
	pubBytes  []byte
}

// GenerateKeyPair 生成 P-256 密钥对。kid 为空时自动生成 "ss_" + hex(sha256(pub)[:6])。
func GenerateKeyPair(kid string) (KeyPair, error) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return KeyPair{}, fmt.Errorf("generate P-256 key pair: %w", err)
	}
	pubBytes := priv.PublicKey().Bytes()
	privBytes := priv.Bytes()
	defer clear(privBytes)

	if kid == "" {
		sum := sha256.Sum256(pubBytes)
		kid = "ss_" + hex.EncodeToString(sum[:6])
	} else if err := validateKID(kid); err != nil {
		return KeyPair{}, err
	}
	return KeyPair{
		KID:           kid,
		PublicKeyB64:  base64.StdEncoding.EncodeToString(pubBytes),
		PrivateKeyB64: base64.StdEncoding.EncodeToString(privBytes),
	}, nil
}

// NewSealer 校验 kid 与 65 字节非压缩 P-256 公钥并构造密封器。
func NewSealer(kid, publicKeyB64 string) (*Sealer, error) {
	if err := validateKID(kid); err != nil {
		return nil, err
	}
	pubBytes, err := decodeKeyB64(publicKeyB64)
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}
	if len(pubBytes) != p256PublicKeySize || pubBytes[0] != 0x04 {
		return nil, fmt.Errorf("invalid P-256 uncompressed public key length: %d", len(pubBytes))
	}
	pub, err := ecdh.P256().NewPublicKey(pubBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid P-256 public key: %w", err)
	}
	copied := make([]byte, len(pubBytes))
	copy(copied, pubBytes)
	return &Sealer{
		kid:       kid,
		publicKey: pub,
		pubBytes:  copied,
	}, nil
}

// KID 返回当前密封器绑定的密钥标识。
func (s *Sealer) KID() string {
	if s == nil {
		return ""
	}
	return s.kid
}

// CanonicalDirection 规范化方向标识（去除首尾空白并转大写）。
func CanonicalDirection(direction string) string {
	return strings.ToUpper(strings.TrimSpace(direction))
}

// CanonicalStructuredPath 规范化结构化路径，与服务端 api_sensitive_fields.structured_path 构造口径完全一致。
func CanonicalStructuredPath(location, field string) string {
	location = strings.TrimSpace(location)
	field = strings.TrimSpace(field)
	path := field
	if location != "" && field != "" {
		path = location + "." + field
	} else if location != "" {
		path = location
	}
	if len(path) > MaxStructuredPathLen {
		path, _ = truncateUTF8Bytes(path, MaxStructuredPathLen)
	}
	return path
}

// Seal 将原始样本截断至 ≤512 字节后使用临时 P-256 ECDH + HKDF-SHA256 + AES-256-GCM 密封。
// AAD 绑定版本、kid、方向和结构化路径，防止密文在不同字段或方向间移植重放。
func (s *Sealer) Seal(raw, direction, structuredPath string) (string, error) {
	if s == nil || s.publicKey == nil {
		return "", errors.New("sampleseal: nil sealer")
	}
	dir := CanonicalDirection(direction)
	path := strings.TrimSpace(structuredPath)
	if dir == "" || path == "" {
		return "", errors.New("sampleseal: direction and structured_path are required")
	}

	val, truncated := truncateUTF8Bytes(raw, MaxPlaintextBytes)
	plaintext, err := marshalPayloadFit(val, truncated, s.kid)
	if err != nil {
		return "", err
	}
	defer clear(plaintext)

	ephem, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("sampleseal: generate ephemeral key: %w", err)
	}
	shared, err := ephem.ECDH(s.publicKey)
	if err != nil {
		return "", fmt.Errorf("sampleseal: ecdh: %w", err)
	}
	defer clear(shared)

	ephemPub := ephem.PublicKey().Bytes()
	aesKey, err := deriveAESKey(shared, s.kid, ephemPub, s.pubBytes)
	if err != nil {
		return "", err
	}
	defer clear(aesKey)

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return "", fmt.Errorf("sampleseal: aes: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("sampleseal: gcm: %w", err)
	}
	nonce := make([]byte, gcmNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("sampleseal: nonce: %w", err)
	}

	blob := make([]byte, 0, p256PublicKeySize+gcmNonceSize+len(plaintext)+gcmTagSize)
	blob = append(blob, ephemPub...)
	blob = append(blob, nonce...)
	blob = aead.Seal(blob, nonce, plaintext, buildAAD(s.kid, dir, path))

	sealed := Prefix + s.kid + ":" + base64.RawURLEncoding.EncodeToString(blob)
	if len(sealed) > MaxSealedLen {
		return "", fmt.Errorf("sampleseal: sealed length %d exceeds limit %d", len(sealed), MaxSealedLen)
	}
	return sealed, nil
}

// ParseKID 校验密文样本前缀、总长度、kid 格式及内部载荷结构，返回 kid。
func ParseKID(sealed string) (string, error) {
	kid, _, err := parseSealed(sealed)
	if err != nil {
		return "", err
	}
	return kid, nil
}

// Open 使用接收方私钥及绑定 AAD（direction + structuredPath）验签并解封样本。
func Open(sealed, privateKeyB64, direction, structuredPath string) (SealedPayload, error) {
	kid, blob, err := parseSealed(sealed)
	if err != nil {
		return SealedPayload{}, err
	}
	dir := CanonicalDirection(direction)
	path := strings.TrimSpace(structuredPath)
	if dir == "" || path == "" {
		return SealedPayload{}, errors.New("sampleseal: direction and structured_path are required")
	}

	privBytes, err := decodeKeyB64(privateKeyB64)
	if err != nil {
		return SealedPayload{}, fmt.Errorf("sampleseal: decode private key: %w", err)
	}
	defer clear(privBytes)
	if len(privBytes) != p256PrivateKeySize {
		return SealedPayload{}, fmt.Errorf("sampleseal: invalid P-256 private key length: %d", len(privBytes))
	}
	priv, err := ecdh.P256().NewPrivateKey(privBytes)
	if err != nil {
		return SealedPayload{}, fmt.Errorf("sampleseal: invalid P-256 private key: %w", err)
	}

	ephemPubBytes := blob[:p256PublicKeySize]
	ephemPub, err := ecdh.P256().NewPublicKey(ephemPubBytes)
	if err != nil {
		return SealedPayload{}, fmt.Errorf("sampleseal: invalid ephemeral public key: %w", err)
	}
	shared, err := priv.ECDH(ephemPub)
	if err != nil {
		return SealedPayload{}, fmt.Errorf("sampleseal: ecdh: %w", err)
	}
	defer clear(shared)

	recipientPubBytes := priv.PublicKey().Bytes()
	aesKey, err := deriveAESKey(shared, kid, ephemPubBytes, recipientPubBytes)
	if err != nil {
		return SealedPayload{}, err
	}
	defer clear(aesKey)

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return SealedPayload{}, fmt.Errorf("sampleseal: aes: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return SealedPayload{}, fmt.Errorf("sampleseal: gcm: %w", err)
	}
	nonce := blob[p256PublicKeySize : p256PublicKeySize+gcmNonceSize]
	ciphertext := blob[p256PublicKeySize+gcmNonceSize:]
	plain, err := aead.Open(nil, nonce, ciphertext, buildAAD(kid, dir, path))
	if err != nil {
		return SealedPayload{}, fmt.Errorf("sampleseal: authentication failed: %w", err)
	}
	defer clear(plain)

	var payload SealedPayload
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&payload); err != nil {
		return SealedPayload{}, fmt.Errorf("sampleseal: decode payload: %w", err)
	}
	return payload, nil
}

func parseSealed(sealed string) (string, []byte, error) {
	if sealed == "" || len(sealed) > MaxSealedLen {
		return "", nil, errors.New("sampleseal: invalid sealed length")
	}
	if !strings.HasPrefix(sealed, Prefix) {
		return "", nil, errors.New("sampleseal: invalid prefix")
	}
	rest := strings.TrimPrefix(sealed, Prefix)
	sep := strings.IndexByte(rest, ':')
	if sep <= 0 || sep == len(rest)-1 {
		return "", nil, errors.New("sampleseal: malformed token")
	}
	kid := rest[:sep]
	encoded := rest[sep+1:]
	if strings.IndexByte(encoded, ':') >= 0 {
		return "", nil, errors.New("sampleseal: unexpected separator in payload")
	}
	if err := validateKID(kid); err != nil {
		return "", nil, err
	}
	blob, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return "", nil, fmt.Errorf("sampleseal: decode payload: %w", err)
	}
	if len(blob) < minSealedBlobSize || blob[0] != 0x04 {
		return "", nil, errors.New("sampleseal: malformed ciphertext blob")
	}
	if _, err := ecdh.P256().NewPublicKey(blob[:p256PublicKeySize]); err != nil {
		return "", nil, fmt.Errorf("sampleseal: invalid ephemeral public key: %w", err)
	}
	return kid, blob, nil
}

func validateKID(kid string) error {
	if len(kid) == 0 || len(kid) > maxKIDLen {
		return fmt.Errorf("sampleseal: kid length must be 1..%d", maxKIDLen)
	}
	for i := 0; i < len(kid); i++ {
		c := kid[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return errors.New("sampleseal: kid may only contain [A-Za-z0-9_-]")
	}
	return nil
}

func decodeKeyB64(encoded string) ([]byte, error) {
	s := strings.TrimSpace(encoded)
	if s == "" {
		return nil, errors.New("empty base64 key")
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}

func deriveAESKey(shared []byte, kid string, ephemPub, recipientPub []byte) ([]byte, error) {
	salt := make([]byte, 0, len(kid)+len(ephemPub)+len(recipientPub))
	salt = append(salt, kid...)
	salt = append(salt, ephemPub...)
	salt = append(salt, recipientPub...)
	key, err := hkdf.Key(sha256.New, shared, salt, HKDFInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("sampleseal: hkdf: %w", err)
	}
	return key, nil
}

func buildAAD(kid, dir, path string) []byte {
	aad := make([]byte, 0, len(aadPrefix)+len(kid)+1+len(dir)+1+len(path))
	aad = append(aad, aadPrefix...)
	aad = append(aad, kid...)
	aad = append(aad, 0)
	aad = append(aad, dir...)
	aad = append(aad, 0)
	aad = append(aad, path...)
	return aad
}

func truncateUTF8Bytes(s string, maxBytes int) (string, bool) {
	if maxBytes <= 0 {
		return "", len(s) > 0
	}
	if len(s) <= maxBytes {
		return s, false
	}
	cut := 0
	for i := range s {
		if i > maxBytes {
			break
		}
		cut = i
	}
	// 当首个 rune 自身就超过 maxBytes 时 cut=0；否则再检查最后一段是否刚好在边界内
	if cut == 0 {
		_, size := utf8.DecodeRuneInString(s)
		if size <= maxBytes {
			cut = size
		}
	}
	return s[:cut], true
}

// marshalPayloadFit 将 SealedPayload 编码为紧凑 JSON（关闭 HTML 转义），并保证密封后总长不超过 MaxSealedLen。
// 正常文本在 512 字节内编码后恒远小于上限；若含大量控制字符导致 JSON 转义膨胀，则按 rune 边界安全回缩并标记 Truncated。
func marshalPayloadFit(val string, truncated bool, kid string) ([]byte, error) {
	headerLen := len(Prefix) + len(kid) + 1
	maxEncodedPayloadLen := MaxSealedLen - headerLen
	maxBlobBytes := (maxEncodedPayloadLen * 3) / 4
	maxJSONBytes := maxBlobBytes - (p256PublicKeySize + gcmNonceSize + gcmTagSize)
	if maxJSONBytes <= 16 {
		return nil, errors.New("sampleseal: insufficient sealed length budget")
	}
	for {
		raw, err := encodePayloadJSON(SealedPayload{Value: val, Truncated: truncated})
		if err != nil {
			return nil, fmt.Errorf("sampleseal: marshal payload: %w", err)
		}
		if len(raw) <= maxJSONBytes || len(val) == 0 {
			return raw, nil
		}
		// 按 rune 边界收紧一半剩余字节，防极端控制字符转义突破 MaxSealedLen
		nextBudget := len(val) / 2
		if nextBudget == len(val) {
			nextBudget--
		}
		val, _ = truncateUTF8Bytes(val, nextBudget)
		truncated = true
	}
}

func encodePayloadJSON(p SealedPayload) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(p); err != nil {
		return nil, err
	}
	out := buf.Bytes()
	if len(out) > 0 && out[len(out)-1] == '\n' {
		out = out[:len(out)-1]
	}
	return append([]byte(nil), out...), nil
}

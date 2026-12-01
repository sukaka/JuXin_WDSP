// sample_keyring.go 敏感数据样本非对称密封密钥环管理（P-256 密钥对加密存储于 system_settings）。
//
// 安全不变量：
//   - 密钥环 JSON 经主密钥（JIUZHANG_MASTER_KEY / encryption.Service）AES-256-GCM 加密后
//     存于 system_settings(gateway_runtime, api_sensitive_sample_keyring)，is_sensitive=TRUE；
//   - 网关发布仅下发当前公钥（sampleseal.PublicKeyConfig），私钥永不离开管理面进程；
//   - 首次发布且配置为空时原子初始化（CreateStringIfAbsentOrEmpty），防并发竞态覆盖；
//   - 若配置非空但解密/JSON/密钥校验失败则 fail-hard 报错，绝不静默覆盖历史私钥；
//   - 解封时按密文携带的 kid 在密钥环全量历史键中检索私钥，兼容未来密钥轮换。
package apisecurity

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"context"

	"github.com/google/uuid"
	"github.com/jiuzhang-waf/gateway/dynamic_security/sampleseal"
)

const (
	// SampleKeyringSettingsGroup 密钥环所在的系统设置分组。
	SampleKeyringSettingsGroup = "gateway_runtime"
	// SampleKeyringSettingsKey 密钥环所在的系统设置键名。
	SampleKeyringSettingsKey = "api_sensitive_sample_keyring"
	// sampleKeyringDescription 首次自动初始化写入的设置说明。
	sampleKeyringDescription = "敏感数据样本非对称密封密钥环（密文 JSON，仅管理面持有私钥，网关仅下发公钥）"
	// maxSampleKeyringEntries 密钥环最大历史键条数上限，防配置膨胀。
	maxSampleKeyringEntries = 64
	p256PrivateKeySize      = 32
	p256PublicKeySize       = 65
)

var (
	// ErrSampleKeyUnavailable 密钥环未配置、未装配或主密钥解密不可用（HTTP 503）。
	ErrSampleKeyUnavailable = errors.New("敏感样本解密密钥未配置或不可用")
	// ErrSampleKeyNotFound 密文引用的 kid 不在密钥环中（HTTP 422）。
	ErrSampleKeyNotFound = errors.New("敏感样本密钥标识不存在或已轮换")
	// ErrSampleDecryptFailed 密文格式非法、篡改或 AAD 上下文不匹配（HTTP 422）。
	ErrSampleDecryptFailed = errors.New("加密样本解密失败或上下文不匹配")
)

// SampleKeyringEntry 密钥环内单个版本的 P-256 密钥对记录。
type SampleKeyringEntry struct {
	PublicKeyB64  string `json:"public_key_b64"`
	PrivateKeyB64 string `json:"private_key_b64"`
	CreatedAt     string `json:"created_at"`
}

// SampleKeyringData 加密持久化于 system_settings 的密钥环 JSON 载荷。
type SampleKeyringData struct {
	CurrentKID string                        `json:"current_kid"`
	Keys       map[string]SampleKeyringEntry `json:"keys"`
}

// SensitiveSampleOpener 单条敏感字段密文解封接口（*SampleKeyring 实现；测试可注入替身）。
type SensitiveSampleOpener interface {
	OpenSample(ctx context.Context, sealed, direction, structuredPath string) (payload sampleseal.SealedPayload, kid string, err error)
}

// SampleKeyring 敏感数据样本非对称密钥环读写与解封器。
type SampleKeyring struct {
	get                   func(ctx context.Context, group, key, def string) string
	createIfAbsentOrEmpty func(ctx context.Context, group, key, value, description string, operatorID uuid.UUID) (bool, error)
	encrypt               func(plaintext string) (string, error)
	decrypt               func(encoded string) (string, error)
}

// NewSampleKeyring 构造密钥环管理器。
// 参数与 settings.Service.GetString / CreateStringIfAbsentOrEmpty 及 encryption.Service.Encrypt / Decrypt 对齐。
func NewSampleKeyring(
	get func(ctx context.Context, group, key, def string) string,
	createIfAbsentOrEmpty func(ctx context.Context, group, key, value, description string, operatorID uuid.UUID) (bool, error),
	encrypt func(plaintext string) (string, error),
	decrypt func(encoded string) (string, error),
) *SampleKeyring {
	return &SampleKeyring{
		get:                   get,
		createIfAbsentOrEmpty: createIfAbsentOrEmpty,
		encrypt:               encrypt,
		decrypt:               decrypt,
	}
}

// LoadPublicKey 读取当前生效的密封公钥；createIfAbsent=true 且设置尚未初始化时原子创建新密钥对并加密落库。
// 若已有非空设置但解密或格式校验失败则 fail-hard 报错，绝不静默覆盖既有密钥环。
func (k *SampleKeyring) LoadPublicKey(ctx context.Context, createIfAbsent bool) (*sampleseal.PublicKeyConfig, error) {
	if k == nil || k.get == nil || k.decrypt == nil {
		return nil, fmt.Errorf("sample seal keyring: settings/encryption 未装配")
	}
	data, found, err := k.readAndDecrypt(ctx)
	if err != nil {
		return nil, err
	}
	if found {
		cur := data.Keys[data.CurrentKID]
		return &sampleseal.PublicKeyConfig{
			KID:          data.CurrentKID,
			PublicKeyB64: cur.PublicKeyB64,
		}, nil
	}
	if !createIfAbsent || k.createIfAbsentOrEmpty == nil || k.encrypt == nil {
		return nil, nil
	}
	return k.ensureInitializedPublicKey(ctx)
}

// OpenSample 使用密钥环中匹配密文 kid 的私钥按绑定 AAD（direction + structuredPath）解封原始样本。
// 返回载荷、解析出的 kid（若可解析）及分类错误（ErrSampleKeyUnavailable / ErrSampleKeyNotFound / ErrSampleDecryptFailed）。
func (k *SampleKeyring) OpenSample(ctx context.Context, sealed, direction, structuredPath string) (sampleseal.SealedPayload, string, error) {
	parsedKID, parseErr := sampleseal.ParseKID(strings.TrimSpace(sealed))
	if k == nil || k.get == nil || k.decrypt == nil {
		return sampleseal.SealedPayload{}, parsedKID, ErrSampleKeyUnavailable
	}
	data, found, err := k.readAndDecrypt(ctx)
	if err != nil || !found {
		return sampleseal.SealedPayload{}, parsedKID, ErrSampleKeyUnavailable
	}
	if parseErr != nil {
		return sampleseal.SealedPayload{}, "", fmt.Errorf("%w: %v", ErrSampleDecryptFailed, parseErr)
	}
	entry, ok := data.Keys[parsedKID]
	if !ok || strings.TrimSpace(entry.PrivateKeyB64) == "" {
		return sampleseal.SealedPayload{}, parsedKID, ErrSampleKeyNotFound
	}
	payload, err := sampleseal.Open(strings.TrimSpace(sealed), entry.PrivateKeyB64, direction, structuredPath)
	if err != nil {
		return sampleseal.SealedPayload{}, parsedKID, fmt.Errorf("%w: %v", ErrSampleDecryptFailed, err)
	}
	return payload, parsedKID, nil
}

func (k *SampleKeyring) ensureInitializedPublicKey(ctx context.Context) (*sampleseal.PublicKeyConfig, error) {
	kp, err := sampleseal.GenerateKeyPair("")
	if err != nil {
		return nil, fmt.Errorf("generate sample seal key pair: %w", err)
	}
	data := SampleKeyringData{
		CurrentKID: kp.KID,
		Keys: map[string]SampleKeyringEntry{
			kp.KID: {
				PublicKeyB64:  kp.PublicKeyB64,
				PrivateKeyB64: kp.PrivateKeyB64,
				CreatedAt:     time.Now().UTC().Format(time.RFC3339),
			},
		},
	}
	rawJSON, err := json.Marshal(data)
	if err != nil {
		return nil, fmt.Errorf("marshal sample seal keyring: %w", err)
	}
	defer clear(rawJSON)

	cipherText, err := k.encrypt(string(rawJSON))
	if err != nil {
		return nil, fmt.Errorf("encrypt sample seal keyring: %w", err)
	}
	created, err := k.createIfAbsentOrEmpty(ctx, SampleKeyringSettingsGroup, SampleKeyringSettingsKey,
		cipherText, sampleKeyringDescription, uuid.Nil)
	if err != nil {
		return nil, fmt.Errorf("persist sample seal keyring: %w", err)
	}
	if created {
		return &sampleseal.PublicKeyConfig{
			KID:          kp.KID,
			PublicKeyB64: kp.PublicKeyB64,
		}, nil
	}
	// 并发初始化竞争失败：重读数据库赢家并完整校验（绝不覆盖）
	winner, found, err := k.readAndDecrypt(ctx)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("sample seal keyring 并发初始化后重读为空")
	}
	cur := winner.Keys[winner.CurrentKID]
	return &sampleseal.PublicKeyConfig{
		KID:          winner.CurrentKID,
		PublicKeyB64: cur.PublicKeyB64,
	}, nil
}

func (k *SampleKeyring) readAndDecrypt(ctx context.Context) (*SampleKeyringData, bool, error) {
	raw := strings.TrimSpace(k.get(ctx, SampleKeyringSettingsGroup, SampleKeyringSettingsKey, ""))
	if raw == "" {
		return nil, false, nil
	}
	plain, err := k.decrypt(raw)
	if err != nil {
		return nil, false, fmt.Errorf("decrypt api sensitive sample keyring: %w", err)
	}
	plainBytes := []byte(strings.TrimSpace(plain))
	defer clear(plainBytes)

	data, err := parseAndValidateSampleKeyring(plainBytes)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func parseAndValidateSampleKeyring(raw []byte) (*SampleKeyringData, error) {
	var data SampleKeyringData
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&data); err != nil {
		return nil, fmt.Errorf("invalid api sensitive sample keyring json: %w", err)
	}
	data.CurrentKID = strings.TrimSpace(data.CurrentKID)
	if data.CurrentKID == "" || len(data.Keys) == 0 {
		return nil, fmt.Errorf("api sensitive sample keyring 缺少 current_kid 或 keys")
	}
	if len(data.Keys) > maxSampleKeyringEntries {
		return nil, fmt.Errorf("api sensitive sample keyring 键数量超过上限 %d", maxSampleKeyringEntries)
	}
	if _, ok := data.Keys[data.CurrentKID]; !ok {
		return nil, fmt.Errorf("api sensitive sample keyring current_kid %q 不在 keys 中", data.CurrentKID)
	}
	for kid, entry := range data.Keys {
		if _, err := sampleseal.NewSealer(kid, entry.PublicKeyB64); err != nil {
			return nil, fmt.Errorf("api sensitive sample keyring 公钥校验失败(kid=%q): %w", kid, err)
		}
		if err := validateP256KeyPairMatch(entry.PublicKeyB64, entry.PrivateKeyB64); err != nil {
			return nil, fmt.Errorf("api sensitive sample keyring 私钥校验失败(kid=%q): %w", kid, err)
		}
	}
	return &data, nil
}

func validateP256KeyPairMatch(publicKeyB64, privateKeyB64 string) error {
	pubBytes, err := decodeKeyBase64(publicKeyB64)
	if err != nil || len(pubBytes) != p256PublicKeySize || pubBytes[0] != 0x04 {
		return errors.New("invalid P-256 public key")
	}
	privBytes, err := decodeKeyBase64(privateKeyB64)
	if err != nil {
		return errors.New("invalid P-256 private key encoding")
	}
	defer clear(privBytes)
	if len(privBytes) != p256PrivateKeySize {
		return fmt.Errorf("invalid P-256 private key length %d", len(privBytes))
	}
	priv, err := ecdh.P256().NewPrivateKey(privBytes)
	if err != nil {
		return errors.New("invalid P-256 private key")
	}
	if !bytes.Equal(priv.PublicKey().Bytes(), pubBytes) {
		return errors.New("P-256 public/private key mismatch")
	}
	return nil
}

func decodeKeyBase64(encoded string) ([]byte, error) {
	s := strings.TrimSpace(encoded)
	if s == "" {
		return nil, errors.New("empty base64")
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}

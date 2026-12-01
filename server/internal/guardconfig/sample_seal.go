// sample_seal.go 敏感数据样本非对称密封公钥下发：
//   - 管理面独立持有加密密钥环（gateway_runtime.api_sensitive_sample_keyring，密文存于 system_settings）；
//   - 发布时仅解密读取当前公钥（sampleseal.PublicKeyConfig）下发网关，零私钥出管理面；
//   - 首次 WDSP 发布且密钥环为空时原子初始化；已有密钥环但解密/校验失败则 fail-hard 中止发布；
//   - 公钥不参与 api_policy_version 版本戳计算（密钥轮换不视为防护策略变更）。
package guardconfig

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jiuzhang-waf/gateway/dynamic_security/sampleseal"
	"github.com/jiuzhang-waf/server/internal/apisecurity"
)

// SensitiveSampleSealLoader 读取网关侧密封公钥（createIfAbsent=true 时允许原子首次初始化）。
type SensitiveSampleSealLoader func(ctx context.Context, createIfAbsent bool) (*sampleseal.PublicKeyConfig, error)

// NewSensitiveSampleSealLoader 构造敏感数据样本密封公钥加载器。
func NewSensitiveSampleSealLoader(
	get func(ctx context.Context, group, key, def string) string,
	createIfAbsentOrEmpty func(ctx context.Context, group, key, value, description string, operatorID uuid.UUID) (bool, error),
	encrypt func(plaintext string) (string, error),
	decrypt func(encoded string) (string, error),
) SensitiveSampleSealLoader {
	kr := apisecurity.NewSampleKeyring(get, createIfAbsentOrEmpty, encrypt, decrypt)
	return kr.LoadPublicKey
}

// SetSensitiveSampleSealLoader 注入敏感数据样本密封公钥加载器（nil 时不下发公钥，网关降级不密封）。
func (p *Provider) SetSensitiveSampleSealLoader(l SensitiveSampleSealLoader) {
	p.sensitiveSampleSeal = l
}

// loadAPISensitiveSampleSeal 读取并复核当前密封公钥；读取/解密/公钥校验失败中止发布（fail-hard）。
func (p *Provider) loadAPISensitiveSampleSeal(ctx context.Context, createIfAbsent bool) (*sampleseal.PublicKeyConfig, error) {
	if p.sensitiveSampleSeal == nil {
		return nil, nil
	}
	pub, err := p.sensitiveSampleSeal(ctx, createIfAbsent)
	if err != nil {
		return nil, fmt.Errorf("load api sensitive sample seal public key: %w", err)
	}
	if pub == nil {
		return nil, nil
	}
	if _, err := sampleseal.NewSealer(pub.KID, pub.PublicKeyB64); err != nil {
		return nil, fmt.Errorf("invalid api sensitive sample seal public key: %w", err)
	}
	return &sampleseal.PublicKeyConfig{
		KID:          pub.KID,
		PublicKeyB64: pub.PublicKeyB64,
	}, nil
}

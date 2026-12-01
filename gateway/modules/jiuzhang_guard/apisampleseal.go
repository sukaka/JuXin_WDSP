package jiuzhang_guard

import (
	"fmt"

	"github.com/jiuzhang-waf/gateway/dynamic_security/sampleseal"
)

// compileAPISensitiveSampleSealer 校验并装配敏感样本公钥密封器。
// cfg 为 nil 时优雅降级返回 (nil, nil)，网关仅产出脱敏样本、不产出 sealed_sample；
// cfg 非空但 kid 或公钥非法时 fail-closed 返回明确错误，拒绝加载。
func compileAPISensitiveSampleSealer(cfg *sampleseal.PublicKeyConfig) (*sampleseal.Sealer, error) {
	if cfg == nil {
		return nil, nil
	}
	sealer, err := sampleseal.NewSealer(cfg.KID, cfg.PublicKeyB64)
	if err != nil {
		return nil, fmt.Errorf("api_sensitive_sample_seal: %w", err)
	}
	return sealer, nil
}

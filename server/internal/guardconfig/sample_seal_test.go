package guardconfig

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jiuzhang-waf/gateway/dynamic_security/sampleseal"
	"github.com/jiuzhang-waf/server/internal/apisecurity"
	"github.com/jiuzhang-waf/server/internal/encryption"
	"github.com/jiuzhang-waf/server/internal/gatewayconfig"
)

func TestSensitiveSampleSealLoader_AutoInitStableAndFailHard(t *testing.T) {
	enc, err := encryption.NewWithKey([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	stored := ""
	createCalls := 0
	get := func(_ context.Context, group, key, def string) string {
		if group == apisecurity.SampleKeyringSettingsGroup && key == apisecurity.SampleKeyringSettingsKey {
			return stored
		}
		return def
	}
	createIfAbsentOrEmpty := func(_ context.Context, group, key, value, _ string, _ uuid.UUID) (bool, error) {
		if group == apisecurity.SampleKeyringSettingsGroup && key == apisecurity.SampleKeyringSettingsKey {
			createCalls++
			if stored != "" {
				return false, nil
			}
			stored = value
			return true, nil
		}
		return false, nil
	}

	loader := NewSensitiveSampleSealLoader(get, createIfAbsentOrEmpty, enc.Encrypt, enc.Decrypt)
	p := &Provider{}
	p.SetSensitiveSampleSealLoader(loader)

	// 1. 只读模式（createIfAbsent=false）在空设置时不自动生成
	pubNone, err := p.loadAPISensitiveSampleSeal(context.Background(), false)
	if err != nil || pubNone != nil || stored != "" {
		t.Fatalf("readonly load on empty setting = %+v err=%v stored=%q", pubNone, err, stored)
	}

	// 2. 发布模式（createIfAbsent=true）自动生成 P-256 密钥环并仅返回公钥
	pub1, err := p.loadAPISensitiveSampleSeal(context.Background(), true)
	if err != nil || pub1 == nil || pub1.KID == "" || pub1.PublicKeyB64 == "" {
		t.Fatalf("auto-init load failed: pub=%+v err=%v", pub1, err)
	}
	if createCalls != 1 || stored == "" {
		t.Fatalf("expected 1 persisted encrypted keyring, calls=%d", createCalls)
	}
	// 验证下发对象序列化仅含公钥，绝不含私钥字段
	pubJSON, err := json.Marshal(pub1)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(pubJSON), "private_key") {
		t.Fatalf("public config must never contain private_key: %s", pubJSON)
	}
	// 验证存储于设置表中的是密文而非明文 JSON
	if strings.Contains(stored, "private_key_b64") || strings.Contains(stored, pub1.PublicKeyB64) {
		t.Fatalf("stored keyring must be encrypted, got %s", stored)
	}

	// 3. 重复发布稳定：返回同一 kid 与公钥，不重新生成
	pub2, err := p.loadAPISensitiveSampleSeal(context.Background(), true)
	if err != nil || pub2 == nil || pub2.KID != pub1.KID || pub2.PublicKeyB64 != pub1.PublicKeyB64 {
		t.Fatalf("repeated publish unstable: pub1=%+v pub2=%+v err=%v", pub1, pub2, err)
	}
	if createCalls != 1 {
		t.Fatalf("repeated publish must not re-create keyring, calls=%d", createCalls)
	}

	// 4. 用下发公钥密封，再用后端密钥环解封往返通过
	sealer, err := sampleseal.NewSealer(pub1.KID, pub1.PublicKeyB64)
	if err != nil {
		t.Fatalf("NewSealer from published pubkey: %v", err)
	}
	sealed, err := sealer.Seal("P@ss1234", "REQUEST", "json.password")
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	kr := apisecurity.NewSampleKeyring(get, createIfAbsentOrEmpty, enc.Encrypt, enc.Decrypt)
	opened, kid, err := kr.OpenSample(context.Background(), sealed, "REQUEST", "json.password")
	if err != nil || kid != pub1.KID || opened.Value != "P@ss1234" {
		t.Fatalf("OpenSample roundtrip = %+v kid=%q err=%v", opened, kid, err)
	}

	// 5. 坏密文 fail-hard，且绝不静默覆盖历史密钥环
	corrupted := "corrupted-ciphertext-do-not-overwrite"
	stored = corrupted
	if _, err := p.loadAPISensitiveSampleSeal(context.Background(), true); err == nil {
		t.Fatal("corrupted ciphertext must fail-hard")
	}
	if stored != corrupted {
		t.Fatalf("corrupted setting must never be overwritten: got %q", stored)
	}

	// 6. API policy version 不受 APISensitiveSampleSeal 公钥影响
	baseCfg := &gatewayconfig.GuardConfig{APIDynamicProtection: true}
	withPubCfg := &gatewayconfig.GuardConfig{APIDynamicProtection: true, APISensitiveSampleSeal: pub1}
	if v1, v2 := computeAPIPolicyVersion(baseCfg), computeAPIPolicyVersion(withPubCfg); v1 != v2 {
		t.Fatalf("APISensitiveSampleSeal must not affect api_policy_version: %s vs %s", v1, v2)
	}
}

func TestSensitiveSampleSealLoader_ConcurrentRaceUsesWinner(t *testing.T) {
	enc, err := encryption.NewWithKey([]byte("fedcba9876543210fedcba9876543210"))
	if err != nil {
		t.Fatal(err)
	}
	winnerKP, err := sampleseal.GenerateKeyPair("")
	if err != nil {
		t.Fatal(err)
	}
	winnerRaw, _ := json.Marshal(apisecurity.SampleKeyringData{
		CurrentKID: winnerKP.KID,
		Keys: map[string]apisecurity.SampleKeyringEntry{
			winnerKP.KID: {
				PublicKeyB64:  winnerKP.PublicKeyB64,
				PrivateKeyB64: winnerKP.PrivateKeyB64,
				CreatedAt:     "2026-12-01T00:00:00Z",
			},
		},
	})
	winnerCipher, _ := enc.Encrypt(string(winnerRaw))

	stored := ""
	loader := NewSensitiveSampleSealLoader(
		func(context.Context, string, string, string) string { return stored },
		func(context.Context, string, string, string, string, uuid.UUID) (bool, error) {
			// 模拟另一并发实例抢先写入赢家密钥环
			stored = winnerCipher
			return false, nil
		},
		enc.Encrypt,
		enc.Decrypt,
	)
	pub, err := loader(context.Background(), true)
	if err != nil || pub == nil || pub.KID != winnerKP.KID || pub.PublicKeyB64 != winnerKP.PublicKeyB64 {
		t.Fatalf("concurrent race loser must adopt winner pubkey: pub=%+v err=%v", pub, err)
	}
}

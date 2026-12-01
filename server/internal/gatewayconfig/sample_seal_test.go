package gatewayconfig

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jiuzhang-waf/gateway/dynamic_security/sampleseal"
)

func TestGuardSensitiveSampleSealInjectionAndStrip(t *testing.T) {
	kp, err := sampleseal.GenerateKeyPair("")
	if err != nil {
		t.Fatal(err)
	}
	pub := &sampleseal.PublicKeyConfig{KID: kp.KID, PublicKeyB64: kp.PublicKeyB64}
	app := AppData{AppID: "app-1", Code: "orders"}

	// 1. WDSP 开启时下发公钥且不含私钥
	g := &GuardConfig{
		APIDynamicProtection:   true,
		APISensitiveSampleSeal: pub,
	}
	h := buildGuardHandler(g, app, 0)
	raw, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"api_sensitive_sample_seal"`) || !strings.Contains(string(raw), kp.PublicKeyB64) {
		t.Fatalf("expected api_sensitive_sample_seal in guard handler: %s", raw)
	}
	if strings.Contains(string(raw), kp.PrivateKeyB64) || strings.Contains(string(raw), "private_key") {
		t.Fatalf("guard handler must never contain private key: %s", raw)
	}

	// 2. WDSP 关闭时不下发
	gOff := *g
	gOff.APIDynamicProtection = false
	hOff := buildGuardHandler(&gOff, app, 0)
	if _, exists := hOff["api_sensitive_sample_seal"]; exists {
		t.Fatalf("api_sensitive_sample_seal must be gated by APIDynamicProtection")
	}

	// 3. stripAPIGuardSections 剥除且不修改原对象
	stripped := stripAPIGuardSections(g)
	if stripped.APISensitiveSampleSeal != nil {
		t.Fatalf("stripAPIGuardSections must clear APISensitiveSampleSeal: %+v", stripped.APISensitiveSampleSeal)
	}
	if g.APISensitiveSampleSeal == nil {
		t.Fatal("stripAPIGuardSections must not mutate input")
	}
}

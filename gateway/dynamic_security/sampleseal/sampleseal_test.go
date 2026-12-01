package sampleseal

import (
	"encoding/base64"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestGenerateKeyPairAndRoundTrip(t *testing.T) {
	kp, err := GenerateKeyPair("")
	if err != nil {
		t.Fatalf("GenerateKeyPair auto kid: %v", err)
	}
	if !strings.HasPrefix(kp.KID, "ss_") || len(kp.KID) != 15 {
		t.Fatalf("unexpected auto kid: %q", kp.KID)
	}
	sealer, err := NewSealer(kp.KID, kp.PublicKeyB64)
	if err != nil {
		t.Fatalf("NewSealer: %v", err)
	}
	if sealer.KID() != kp.KID {
		t.Fatalf("KID() = %q, want %q", sealer.KID(), kp.KID)
	}

	const raw = "SuperSecret!Password#2026"
	dir := CanonicalDirection(" request ")
	path := CanonicalStructuredPath("json", "user.password")
	if dir != "REQUEST" || path != "json.user.password" {
		t.Fatalf("canonical mismatch: dir=%q path=%q", dir, path)
	}

	sealed1, err := sealer.Seal(raw, dir, path)
	if err != nil {
		t.Fatalf("Seal #1: %v", err)
	}
	sealed2, err := sealer.Seal(raw, dir, path)
	if err != nil {
		t.Fatalf("Seal #2: %v", err)
	}
	if sealed1 == sealed2 {
		t.Fatal("two seals of identical plaintext must use fresh ephemeral keys and nonces")
	}
	if strings.Contains(sealed1, raw) {
		t.Fatalf("sealed token leaked plaintext: %s", sealed1)
	}
	if !strings.HasPrefix(sealed1, Prefix+kp.KID+":") {
		t.Fatalf("unexpected prefix: %s", sealed1)
	}
	parsedKID, err := ParseKID(sealed1)
	if err != nil || parsedKID != kp.KID {
		t.Fatalf("ParseKID = (%q, %v), want (%q, nil)", parsedKID, err, kp.KID)
	}

	got, err := Open(sealed1, kp.PrivateKeyB64, "REQUEST", "json.user.password")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if got.Value != raw || got.Truncated {
		t.Fatalf("Open payload = %+v, want Value=%q Truncated=false", got, raw)
	}
}

func TestSealTruncatesUTF8Safely(t *testing.T) {
	kp, err := GenerateKeyPair("k_utf8-1")
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	sealer, err := NewSealer(kp.KID, kp.PublicKeyB64)
	if err != nil {
		t.Fatalf("NewSealer: %v", err)
	}

	// 每个汉字 3 字节，200 个汉字 = 600 字节 > MaxPlaintextBytes(512)，应安全截断至 510 字节（170 个汉字）
	raw := strings.Repeat("密", 200)
	sealed, err := sealer.Seal(raw, "RESPONSE", "response_body.secret")
	if err != nil {
		t.Fatalf("Seal utf8: %v", err)
	}
	if len(sealed) > MaxSealedLen {
		t.Fatalf("sealed len %d > %d", len(sealed), MaxSealedLen)
	}
	got, err := Open(sealed, kp.PrivateKeyB64, "RESPONSE", "response_body.secret")
	if err != nil {
		t.Fatalf("Open utf8: %v", err)
	}
	if !got.Truncated {
		t.Fatal("expected Truncated=true for >512-byte plaintext")
	}
	if !utf8.ValidString(got.Value) {
		t.Fatal("truncated output must remain valid UTF-8")
	}
	if len(got.Value) > MaxPlaintextBytes || len(got.Value) != 510 {
		t.Fatalf("truncated byte len = %d, want 510 (<= %d)", len(got.Value), MaxPlaintextBytes)
	}

	// 极端控制字符（\x00 在 JSON 中转义为 \u0000 膨胀 6 倍）也不得超 MaxSealedLen
	ctrl := strings.Repeat("\x00", 512)
	sealedCtrl, err := sealer.Seal(ctrl, "REQUEST", "json.bin")
	if err != nil {
		t.Fatalf("Seal ctrl: %v", err)
	}
	if len(sealedCtrl) > MaxSealedLen {
		t.Fatalf("ctrl sealed len %d > %d", len(sealedCtrl), MaxSealedLen)
	}
	gotCtrl, err := Open(sealedCtrl, kp.PrivateKeyB64, "REQUEST", "json.bin")
	if err != nil {
		t.Fatalf("Open ctrl: %v", err)
	}
	if !gotCtrl.Truncated {
		t.Fatal("expected Truncated=true for heavily-escaped 512-byte control string")
	}
}

func TestOpenRejectsWrongKeyTamperingAndAADMismatch(t *testing.T) {
	kp1, err := GenerateKeyPair("kid-1")
	if err != nil {
		t.Fatalf("GenerateKeyPair 1: %v", err)
	}
	kp2, err := GenerateKeyPair("kid-2")
	if err != nil {
		t.Fatalf("GenerateKeyPair 2: %v", err)
	}
	sealer, err := NewSealer(kp1.KID, kp1.PublicKeyB64)
	if err != nil {
		t.Fatalf("NewSealer: %v", err)
	}
	sealed, err := sealer.Seal("tok_live_987654", "REQUEST", "header.x-token")
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	if _, err := Open(sealed, kp2.PrivateKeyB64, "REQUEST", "header.x-token"); err == nil {
		t.Fatal("wrong private key must fail")
	}
	if _, err := Open(sealed, kp1.PrivateKeyB64, "RESPONSE", "header.x-token"); err == nil {
		t.Fatal("mismatched direction AAD must fail")
	}
	if _, err := Open(sealed, kp1.PrivateKeyB64, "REQUEST", "header.x-other"); err == nil {
		t.Fatal("mismatched structured_path AAD must fail")
	}

	// 篡改密文末字节
	parts := strings.SplitN(strings.TrimPrefix(sealed, Prefix), ":", 2)
	blob, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	blob[len(blob)-1] ^= 0xff
	tampered := Prefix + parts[0] + ":" + base64.RawURLEncoding.EncodeToString(blob)
	if _, err := Open(tampered, kp1.PrivateKeyB64, "REQUEST", "header.x-token"); err == nil {
		t.Fatal("tampered ciphertext must fail authentication")
	}

	// 篡改 token 中的 kid（即使私钥对，HKDF salt 与 AAD 也绑定 kid）
	swappedKID := Prefix + "kid-other:" + parts[1]
	if _, err := Open(swappedKID, kp1.PrivateKeyB64, "REQUEST", "header.x-token"); err == nil {
		t.Fatal("swapped kid must fail authentication")
	}
}

func TestValidationRejectsMalformedInputs(t *testing.T) {
	for _, badKID := range []string{"bad kid", "a:b", "a/b", strings.Repeat("x", 33)} {
		if _, err := GenerateKeyPair(badKID); err == nil {
			t.Fatalf("GenerateKeyPair(%q) must fail", badKID)
		}
		if _, err := NewSealer(badKID, "AAAA"); err == nil {
			t.Fatalf("NewSealer(%q) must fail", badKID)
		}
	}
	if _, err := NewSealer("", "AAAA"); err == nil {
		t.Fatal("NewSealer empty kid must fail")
	}
	if _, err := NewSealer("valid_kid", "not-base64!!!"); err == nil {
		t.Fatal("NewSealer invalid base64 must fail")
	}
	if _, err := NewSealer("valid_kid", base64.StdEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Fatal("NewSealer short key must fail")
	}

	for _, badSealed := range []string{
		"",
		"enc_v1:k1:abc",
		"seal_v1::abc",
		"seal_v1:bad kid:abc",
		"seal_v1:k1:not!base64",
		"seal_v1:k1:" + base64.RawURLEncoding.EncodeToString([]byte("too-short")),
		"seal_v1:k1:" + strings.Repeat("A", MaxSealedLen),
	} {
		if _, err := ParseKID(badSealed); err == nil {
			t.Fatalf("ParseKID(%q) must fail", badSealed)
		}
	}
}

func TestCanonicalStructuredPathMatchesSweepContract(t *testing.T) {
	if got := CanonicalStructuredPath("json", "user.password"); got != "json.user.password" {
		t.Fatalf("got %q", got)
	}
	if got := CanonicalStructuredPath("", "user.password"); got != "user.password" {
		t.Fatalf("got %q", got)
	}
	if got := CanonicalStructuredPath("response_body", "data.items[].token"); got != "response_body.data.items[].token" {
		t.Fatalf("got %q", got)
	}
	longField := strings.Repeat("a", 600)
	got := CanonicalStructuredPath("json", longField)
	if len(got) != MaxStructuredPathLen {
		t.Fatalf("long structured_path len = %d, want %d", len(got), MaxStructuredPathLen)
	}
}

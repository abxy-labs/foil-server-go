package foil

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

const capTestSecret = "sk_live_cap_test"

func sealLegacyToken(t *testing.T, payload map[string]any, secretKey string) string {
	t.Helper()
	plaintext, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	var compressed bytes.Buffer
	writer := zlib.NewWriter(&compressed)
	if _, err := writer.Write(plaintext); err != nil {
		t.Fatalf("compress payload: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close compressor: %v", err)
	}
	block, err := aes.NewCipher(deriveTokenKey(secretKey))
	if err != nil {
		t.Fatalf("create cipher: %v", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("create GCM: %v", err)
	}
	nonce := make([]byte, tokenNonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("read nonce: %v", err)
	}
	token := append([]byte{legacyTokenVersion}, nonce...)
	token = aead.Seal(token, nonce, compressed.Bytes(), nil)
	return base64.StdEncoding.EncodeToString(token)
}

func fixturePayloadWithPadding(t *testing.T, padding int) map[string]any {
	t.Helper()
	fixture := loadFixture[struct {
		Payload map[string]any `json:"payload"`
	}](t, "sealed-token/vector.v1.json")
	fixture.Payload["padding"] = strings.Repeat("a", padding)
	return fixture.Payload
}

func TestVerifyFoilTokenFixture(t *testing.T) {
	fixture := loadFixture[struct {
		Token      string         `json:"token"`
		SecretKey  string         `json:"secretKey"`
		SecretHash string         `json:"secretHash"`
		Payload    map[string]any `json:"payload"`
	}](t, "sealed-token/vector.v1.json")

	verified, err := VerifyFoilToken(fixture.Token, fixture.SecretKey)
	if err != nil {
		t.Fatalf("verify token with secret key: %v", err)
	}
	if verified.SessionID != fixture.Payload["session_id"] {
		t.Fatalf("unexpected session id %#v", verified.SessionID)
	}

	verified, err = VerifyFoilToken(fixture.Token, fixture.SecretHash)
	if err != nil {
		t.Fatalf("verify token with secret hash: %v", err)
	}
	decisionRaw, ok := fixture.Payload["decision"].(map[string]any)
	if !ok || verified.Decision.EventID != decisionRaw["event_id"] {
		t.Fatalf("unexpected decision event id %#v", verified.Decision.EventID)
	}
}

func TestVerifyFoilTokenMultiRecipientFixture(t *testing.T) {
	fixture := loadFixture[struct {
		Token        string         `json:"token"`
		SecretKeys   []string       `json:"secretKeys"`
		SecretHashes []string       `json:"secretHashes"`
		Payload      map[string]any `json:"payload"`
	}](t, "sealed-token/vector.v2.json")

	for _, secret := range append(fixture.SecretKeys, fixture.SecretHashes...) {
		verified, err := VerifyFoilToken(fixture.Token, secret)
		if err != nil {
			t.Fatalf("verify multi-recipient token: %v", err)
		}
		if verified.SessionID != fixture.Payload["session_id"] {
			t.Fatalf("unexpected session id %#v", verified.SessionID)
		}
	}
}

func TestVerifyFoilTokenBotAttributionFixture(t *testing.T) {
	fixture := loadFixture[struct {
		Token      string   `json:"token"`
		SecretKeys []string `json:"secretKeys"`
	}](t, "sealed-token/vector.v2.bot.json")

	verified, err := VerifyFoilToken(fixture.Token, fixture.SecretKeys[0])
	if err != nil {
		t.Fatalf("verify bot token: %v", err)
	}
	if verified.Decision.Verdict == nil || *verified.Decision.Verdict != "bot" {
		t.Fatalf("unexpected verdict %#v", verified.Decision.Verdict)
	}
	// attribution.bot has the session detail shape, so it parses into
	// SessionAttribution, whose confidences are integers from 0 to 100.
	encoded, err := json.Marshal(verified.Attribution.Bot)
	if err != nil {
		t.Fatalf("encode attribution.bot: %v", err)
	}
	var bot SessionAttribution
	if err := json.Unmarshal(encoded, &bot); err != nil {
		t.Fatalf("attribution.bot does not parse as SessionAttribution: %v", err)
	}
	if len(bot.Labels) == 0 || len(bot.Behaviors) == 0 {
		t.Fatalf("expected labels and behaviors, got %#v", bot)
	}
	want := SessionAttributionLabel{Kind: "actor", Value: "automation", Label: "Automation", Confidence: 100}
	if bot.Labels[0] != want {
		t.Fatalf("unexpected actor label %#v", bot.Labels[0])
	}
	for _, label := range bot.Labels {
		if label.Confidence < 0 || label.Confidence > 100 {
			t.Fatalf("label confidence out of range %#v", label)
		}
	}
	for _, behavior := range bot.Behaviors {
		if behavior.Confidence < 0 || behavior.Confidence > 100 {
			t.Fatalf("behavior confidence out of range %#v", behavior)
		}
	}
}

func TestVerifyFoilTokenDecisionScores(t *testing.T) {
	fixture := loadFixture[struct {
		Token      string         `json:"token"`
		SecretKeys []string       `json:"secretKeys"`
		Payload    map[string]any `json:"payload"`
	}](t, "sealed-token/vector.v2.bot.json")

	verified, err := VerifyFoilToken(fixture.Token, fixture.SecretKeys[0])
	if err != nil {
		t.Fatalf("verify bot token: %v", err)
	}
	automation := verified.Decision.Automation
	if automation == nil || *automation != (AutomationScore{Verdict: "bot", Score: 97}) {
		t.Fatalf("unexpected automation %#v", automation)
	}
	anomaly := verified.Decision.Anomaly
	if anomaly == nil || anomaly.Level != AnomalyLevelElevated || anomaly.Score != 72 ||
		anomaly.Device.Level != AnomalyLevelElevated || anomaly.Device.Score != 72 ||
		anomaly.Network.Level != AnomalyLevelNotice || anomaly.Network.Score != 31 {
		t.Fatalf("unexpected anomaly %#v", anomaly)
	}
	if anomaly.Device.Reasons != nil || anomaly.Network.Reasons != nil {
		t.Fatalf("token anomaly sides should carry no reasons, got %#v", anomaly)
	}

	// The typed decision keeps every key of the payload's decision.
	encoded, err := json.Marshal(verified.Decision)
	if err != nil {
		t.Fatalf("encode decision: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("decode decision: %v", err)
	}
	if !reflect.DeepEqual(decoded, fixture.Payload["decision"]) {
		t.Fatalf("typed decision %#v does not match payload decision %#v", decoded, fixture.Payload["decision"])
	}

	for _, path := range []string{"sealed-token/vector.v1.json", "sealed-token/vector.v2.json"} {
		older := loadFixture[struct {
			Token      string   `json:"token"`
			SecretKey  string   `json:"secretKey"`
			SecretKeys []string `json:"secretKeys"`
		}](t, path)
		secret := older.SecretKey
		if secret == "" {
			secret = older.SecretKeys[0]
		}
		verified, err := VerifyFoilToken(older.Token, secret)
		if err != nil {
			t.Fatalf("verify %s: %v", path, err)
		}
		if verified.Decision.Automation != nil || verified.Decision.Anomaly != nil {
			t.Fatalf("%s carries no scores, got %#v", path, verified.Decision)
		}
	}

	var nullScores Decision
	if err := json.Unmarshal([]byte(`{"event_id":"evt_1","verdict":"bot","risk_score":97,"automation":null,"anomaly":null,"evaluated_at":"2026-03-24T20:00:00.000Z"}`), &nullScores); err != nil {
		t.Fatalf("decode decision with null scores: %v", err)
	}
	if nullScores.Automation != nil || nullScores.Anomaly != nil {
		t.Fatalf("null scores should decode as nil, got %#v", nullScores)
	}
}

func TestVerifyFoilTokenSplitOnlyDecision(t *testing.T) {
	fixture := loadFixture[struct {
		Payload map[string]any `json:"payload"`
	}](t, "sealed-token/vector.v2.bot.json")
	payload := fixture.Payload
	decision := payload["decision"].(map[string]any)
	for _, key := range []string{"verdict", "risk_score", "manipulation"} {
		delete(decision, key)
	}

	verified, err := VerifyFoilToken(sealLegacyToken(t, payload, capTestSecret), capTestSecret)
	if err != nil {
		t.Fatalf("verify split-only token: %v", err)
	}
	if verified.Decision.Verdict != nil || verified.Decision.RiskScore != nil || verified.Decision.Manipulation != nil {
		t.Fatalf("split-only token decision should have no legacy fields, got %#v", verified.Decision)
	}
	if verified.Decision.Automation == nil || *verified.Decision.Automation != (AutomationScore{Verdict: "bot", Score: 97}) {
		t.Fatalf("unexpected automation %#v", verified.Decision.Automation)
	}
	if verified.Decision.Anomaly == nil || verified.Decision.Anomaly.Level != AnomalyLevelElevated || verified.Decision.Anomaly.Network.Score != 31 {
		t.Fatalf("unexpected anomaly %#v", verified.Decision.Anomaly)
	}

	// The typed decision encodes back to the payload's decision, with the
	// legacy keys still absent.
	encoded, err := json.Marshal(verified.Decision)
	if err != nil {
		t.Fatalf("encode decision: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("decode decision: %v", err)
	}
	if !reflect.DeepEqual(decoded, decision) {
		t.Fatalf("typed decision %#v does not match payload decision %#v", decoded, decision)
	}
}

func TestSafeVerifyFoilTokenInvalidFixture(t *testing.T) {
	fixture := loadFixture[struct {
		Token string `json:"token"`
	}](t, "sealed-token/invalid.json")

	result := SafeVerifyFoilToken(fixture.Token, "sk_live_fixture_secret")
	if result.OK || result.Error == nil {
		t.Fatal("expected invalid token failure result")
	}
}

func TestVerifyFoilTokenAcceptsPayloadJustUnderSizeCap(t *testing.T) {
	payload := fixturePayloadWithPadding(t, 0)
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	payload = fixturePayloadWithPadding(t, maxTokenPayloadBytes-len(encoded)-64)

	verified, err := VerifyFoilToken(sealLegacyToken(t, payload, capTestSecret), capTestSecret)
	if err != nil {
		t.Fatalf("verify token under the cap: %v", err)
	}
	if verified.Raw["padding"] != payload["padding"] {
		t.Fatal("padding did not round-trip")
	}
}

func TestVerifyFoilTokenRejectsPayloadPastSizeCap(t *testing.T) {
	payload := fixturePayloadWithPadding(t, 2*maxTokenPayloadBytes)

	_, err := VerifyFoilToken(sealLegacyToken(t, payload, capTestSecret), capTestSecret)
	var verificationErr *TokenVerificationError
	if !errors.As(err, &verificationErr) || verificationErr.Message != "Foil token payload is too large." {
		t.Fatalf("expected payload too large error, got %v", err)
	}
}

func TestVerifyFoilTokenMissingSecret(t *testing.T) {
	fixture := loadFixture[struct {
		Token string `json:"token"`
	}](t, "sealed-token/vector.v1.json")

	original := os.Getenv("FOIL_SECRET_KEY")
	defer os.Setenv("FOIL_SECRET_KEY", original)
	_ = os.Unsetenv("FOIL_SECRET_KEY")

	if _, err := VerifyFoilToken(fixture.Token, ""); err == nil {
		t.Fatal("expected missing secret error")
	}
}

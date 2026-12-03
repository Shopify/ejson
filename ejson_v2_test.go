package ejson

import (
	"bytes"
	stdjson "encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Shopify/ejson/crypto"
	ejsonjson "github.com/Shopify/ejson/json"
)

func TestHybridV2EncryptDecryptMultiSessionAndPruning(t *testing.T) {
	keydir := t.TempDir()
	pub, priv, keyID, err := GenerateKeypairForScheme("v2")
	if err != nil {
		t.Fatalf("GenerateKeypairForScheme(v2): %v", err)
	}
	if !strings.HasPrefix(keyID, crypto.HybridKeyIDPrefix) || len(keyID) != 101 {
		t.Fatalf("expected 101-char ejv2-<sha384> key ID, got %d (%q)", len(keyID), keyID)
	}
	if gotID, err := KeyIDForPublicKey(pub); err != nil || gotID != keyID {
		t.Fatalf("KeyIDForPublicKey: got %q err=%v, want %q", gotID, err, keyID)
	}
	if err := os.WriteFile(filepath.Join(keydir, keyID), []byte(priv+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}

	// Session 1: encrypt two initial secrets (no private key needed).
	initial := "{\n  \"_public_key\": \"" + pub + "\",\n  \"_comment\": \"keep me plain\",\n  \"a\": \"secret-one\",\n  \"b\": \"secret-two\"\n}\n"
	var enc1 bytes.Buffer
	if _, err := Encrypt(strings.NewReader(initial), &enc1); err != nil {
		t.Fatalf("Encrypt session 1: %v", err)
	}
	enc1Bytes := enc1.Bytes()

	// Exactly 1 _ejson_v2_session_<sid> field must be written; no _key_id stored in file.
	sessions1, err := ejsonjson.ExtractSessions(enc1Bytes)
	if err != nil || len(sessions1) != 1 {
		t.Fatalf("expected 1 session after session 1, got %d (err=%v)", len(sessions1), err)
	}
	if strings.Contains(string(enc1Bytes), "secret-one") || strings.Contains(string(enc1Bytes), "secret-two") {
		t.Fatalf("plaintext leaked:\n%s", enc1Bytes)
	}
	if !strings.Contains(string(enc1Bytes), `"_comment": "keep me plain"`) {
		t.Fatalf("underscore comment altered:\n%s", enc1Bytes)
	}

	// Idempotence: re-running Encrypt with no plaintext changes must be a byte-for-byte no-op.
	var encNoop bytes.Buffer
	if _, err := Encrypt(bytes.NewReader(enc1Bytes), &encNoop); err != nil {
		t.Fatalf("Encrypt no-op: %v", err)
	}
	if !bytes.Equal(encNoop.Bytes(), enc1Bytes) {
		t.Fatalf("Encrypt was not idempotent:\ngot:\n%s\nwant:\n%s", encNoop.Bytes(), enc1Bytes)
	}

	// Decrypt via keydir lookup (<keydir>/ejv2-<sha384>) and via --key-from-stdin.
	var dec1 bytes.Buffer
	if err := Decrypt(bytes.NewReader(enc1Bytes), &dec1, keydir, ""); err != nil {
		t.Fatalf("Decrypt via keydir: %v", err)
	}
	var decMap map[string]any
	if err := stdjson.Unmarshal(dec1.Bytes(), &decMap); err != nil {
		t.Fatalf("invalid decrypted JSON: %v", err)
	}
	if decMap["a"] != "secret-one" || decMap["b"] != "secret-two" || decMap["_comment"] != "keep me plain" {
		t.Fatalf("unexpected decrypted map: %#v", decMap)
	}
	var decStdin bytes.Buffer
	if err := Decrypt(bytes.NewReader(enc1Bytes), &decStdin, "", priv); err != nil {
		t.Fatalf("Decrypt via user-supplied seed: %v", err)
	}
	if !bytes.Equal(decStdin.Bytes(), dec1.Bytes()) {
		t.Fatal("keydir and user-supplied decrypt outputs differ")
	}

	// Session 2: offline append adds a second independent _ejson_v2_session_<sid2> field.
	edited := strings.Replace(string(enc1Bytes), "\n}\n", ",\n  \"c\": \"secret-three\"\n}\n", 1)
	var enc2 bytes.Buffer
	if _, err := Encrypt(strings.NewReader(edited), &enc2); err != nil {
		t.Fatalf("Encrypt session 2: %v", err)
	}
	enc2Bytes := enc2.Bytes()
	sessions2, err := ejsonjson.ExtractSessions(enc2Bytes)
	if err != nil || len(sessions2) != 2 {
		t.Fatalf("expected 2 sessions after session 2, got %d (err=%v)", len(sessions2), err)
	}
	var m1, m2 map[string]any
	_ = stdjson.Unmarshal(enc1Bytes, &m1)
	_ = stdjson.Unmarshal(enc2Bytes, &m2)
	if m1["a"] != m2["a"] || m1["b"] != m2["b"] {
		t.Fatal("existing EJ[2:...] values were modified on session 2")
	}

	// Both sessions used counter zero. Retaining both must be a byte-for-byte no-op.
	encNoop.Reset()
	if _, err := Encrypt(bytes.NewReader(enc2Bytes), &encNoop); err != nil || !bytes.Equal(encNoop.Bytes(), enc2Bytes) {
		t.Fatalf("multi-session no-op changed or refused the document: %v", err)
	}

	// Decrypting multi-session document recovers all three secrets.
	var dec2 bytes.Buffer
	if err := Decrypt(bytes.NewReader(enc2Bytes), &dec2, keydir, ""); err != nil {
		t.Fatalf("Decrypt session 2: %v", err)
	}
	var decMap2 map[string]any
	_ = stdjson.Unmarshal(dec2.Bytes(), &decMap2)
	if decMap2["a"] != "secret-one" || decMap2["b"] != "secret-two" || decMap2["c"] != "secret-three" {
		t.Fatalf("unexpected multi-session decrypted values: %#v", decMap2)
	}

	// Deleting "c" (the only value from session 2) and running Encrypt prunes session 2's field.
	removedC, err := ejsonjson.DeleteTopLevelField(enc2Bytes, "c")
	if err != nil {
		t.Fatal(err)
	}
	var pruned bytes.Buffer
	if _, err := Encrypt(bytes.NewReader(removedC), &pruned); err != nil {
		t.Fatalf("Encrypt prune: %v", err)
	}
	sessionsPruned, err := ejsonjson.ExtractSessions(pruned.Bytes())
	if err != nil || len(sessionsPruned) != 1 || sessionsPruned[0].ID != sessions1[0].ID {
		t.Fatalf("expected unreferenced session 2 to be pruned, got %v (err=%v)", sessionsPruned, err)
	}

	// Reencrypt compacts the 2-session file back down to 1 session.
	var compacted bytes.Buffer
	if _, err := Reencrypt(bytes.NewReader(enc2Bytes), &compacted, keydir, "", ""); err != nil {
		t.Fatalf("Reencrypt: %v", err)
	}
	sessionsCompacted, err := ejsonjson.ExtractSessions(compacted.Bytes())
	if err != nil || len(sessionsCompacted) != 1 {
		t.Fatalf("expected 1 session after Reencrypt, got %d (err=%v)", len(sessionsCompacted), err)
	}
	var decCompacted bytes.Buffer
	if err := Decrypt(bytes.NewReader(compacted.Bytes()), &decCompacted, keydir, ""); err != nil {
		t.Fatalf("Decrypt compacted: %v", err)
	}
	var decMap3 map[string]any
	_ = stdjson.Unmarshal(decCompacted.Bytes(), &decMap3)
	if decMap3["a"] != "secret-one" || decMap3["b"] != "secret-two" || decMap3["c"] != "secret-three" {
		t.Fatalf("unexpected compacted values: %#v", decMap3)
	}
}

func TestStrictV1V2SeparationAndWholeFileMigration(t *testing.T) {
	keydir := t.TempDir()

	// Create and encrypt a v1 document.
	v1Pub, v1Priv, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keydir, v1Pub), []byte(v1Priv+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	v1Plain := fmt.Sprintf("{\n  \"_public_key\": %q,\n  \"db_password\": \"from-v1\"\n}\n", v1Pub)
	var v1Encrypted bytes.Buffer
	if _, err := Encrypt(strings.NewReader(v1Plain), &v1Encrypted); err != nil {
		t.Fatal(err)
	}

	// Generate a v2 keypair.
	v2Pub, v2Priv, v2KeyID, err := GenerateKeypairForScheme("v2")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keydir, v2KeyID), []byte(v2Priv+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}

	// PQC-9 Decision 4: a v2 file carrying an EJ[1:...] value must be refused on both Encrypt and Decrypt.
	mixedV2 := strings.Replace(v1Encrypted.String(), v1Pub, v2Pub, 1)
	if _, err := Encrypt(strings.NewReader(mixedV2), &bytes.Buffer{}); err == nil {
		t.Fatal("Encrypt must refuse EJ[1:...] inside a v2 file")
	}
	if err := Decrypt(strings.NewReader(mixedV2), &bytes.Buffer{}, keydir, ""); err == nil {
		t.Fatal("Decrypt must refuse EJ[1:...] inside a v2 file")
	}

	// Whole-file migration via Reencrypt(--to-public-key v2Pub).
	var migrated bytes.Buffer
	if _, err := Reencrypt(bytes.NewReader(v1Encrypted.Bytes()), &migrated, keydir, "", v2Pub); err != nil {
		t.Fatalf("Reencrypt v1 -> v2: %v", err)
	}
	migratedStr := migrated.String()
	if strings.Contains(migratedStr, "EJ[1:") || !strings.Contains(migratedStr, "EJ[2:") {
		t.Fatalf("expected pure EJ[2:...] after migration:\n%s", migratedStr)
	}

	// A v1 file carrying an EJ[2:...] value must also be refused on Encrypt and Decrypt.
	mixedV1 := strings.Replace(migratedStr, v2Pub, v1Pub, 1)
	if _, err := Encrypt(strings.NewReader(mixedV1), &bytes.Buffer{}); err == nil {
		t.Fatal("Encrypt must refuse EJ[2:...] inside a v1 file")
	}
	if err := Decrypt(strings.NewReader(mixedV1), &bytes.Buffer{}, keydir, ""); err == nil {
		t.Fatal("Decrypt must refuse EJ[2:...] inside a v1 file")
	}

	// Remove retired v1 key; migrated v2 file decrypts cleanly with only the v2 seed.
	if err := os.Remove(filepath.Join(keydir, v1Pub)); err != nil {
		t.Fatal(err)
	}
	var decMigrated bytes.Buffer
	if err := Decrypt(bytes.NewReader(migrated.Bytes()), &decMigrated, keydir, ""); err != nil {
		t.Fatalf("Decrypt migrated v2 file: %v", err)
	}
	if !strings.Contains(decMigrated.String(), `"db_password": "from-v1"`) {
		t.Fatalf("unexpected migrated plaintext:\n%s", decMigrated.String())
	}
}

func TestV2KnownAnswerTestVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "v2_vectors.json"))
	if err != nil {
		t.Fatalf("read testdata/v2_vectors.json: %v", err)
	}
	var vec struct {
		SchemaVersion int    `json:"schema_version"`
		Suite         string `json:"suite"`
		KeyDeriveIKM  string `json:"key_derive_ikm_hex"`
		PublicKey     string `json:"public_key"`
		KeyID         string `json:"key_id"`
		PrivateKey    string `json:"private_key_hex"`
		SessionID     string `json:"session_id"`
		SessionField  string `json:"session_field"`
		SessionEncB64 string `json:"session_enc_b64"`
		DataKeyHex    string `json:"data_key_hex"`
		Values        []struct {
			Name       string `json:"name"`
			Counter    uint64 `json:"n"`
			Plaintext  string `json:"plaintext"`
			Ciphertext string `json:"ciphertext"`
		} `json:"values"`
		Document         stdjson.RawMessage `json:"document"`
		ExpectedPlainDoc stdjson.RawMessage `json:"expected_plaintext_document"`
		TamperedDocs     []struct {
			Name string             `json:"name"`
			Doc  stdjson.RawMessage `json:"document"`
		} `json:"tampered_documents"`
	}
	if err := stdjson.Unmarshal(raw, &vec); err != nil {
		t.Fatalf("unmarshal v2_vectors.json: %v", err)
	}
	if vec.SchemaVersion != crypto.SchemaVersionHybrid || vec.Suite != crypto.HybridSuiteID {
		t.Fatalf("unexpected vector header: v=%d suite=%q", vec.SchemaVersion, vec.Suite)
	}

	ikm, err := decodeHexStrict(vec.KeyDeriveIKM)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := crypto.DeriveHybridKeypair(ikm)
	if err != nil {
		t.Fatal(err)
	}
	if pub.String() != vec.PublicKey {
		t.Fatal("derived public key mismatch")
	}
	if pub.KeyID() != vec.KeyID {
		t.Fatalf("derived key_id %q != vector %q", pub.KeyID(), vec.KeyID)
	}
	if priv.String() != vec.PrivateKey {
		t.Fatal("derived private key seed mismatch")
	}

	sess, err := crypto.ParseSession(vec.SessionID, vec.SessionEncB64)
	if err != nil {
		t.Fatalf("ParseSession: %v", err)
	}
	if sess.FieldName() != vec.SessionField {
		t.Fatalf("session field %q != %q", sess.FieldName(), vec.SessionField)
	}
	dek, err := crypto.OpenHybridSession(priv, sess)
	if err != nil {
		t.Fatalf("OpenHybridSession: %v", err)
	}
	wantDEK, err := decodeHexStrict(vec.DataKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dek, wantDEK) {
		t.Fatal("exported session data key mismatch")
	}

	// The value ciphertexts are reproduced through the production encrypter in
	// crypto.TestHybridKnownAnswerEncryption.

	var dec bytes.Buffer
	if err := Decrypt(bytes.NewReader(vec.Document), &dec, "", vec.PrivateKey); err != nil {
		t.Fatalf("Decrypt vector document: %v", err)
	}
	var gotObj, wantObj map[string]any
	if err := stdjson.Unmarshal(dec.Bytes(), &gotObj); err != nil {
		t.Fatal(err)
	}
	if err := stdjson.Unmarshal(vec.ExpectedPlainDoc, &wantObj); err != nil {
		t.Fatal(err)
	}
	for _, v := range vec.Values {
		if gotObj[v.Name] != wantObj[v.Name] {
			t.Fatalf("decrypted field %q = %#v, want %#v", v.Name, gotObj[v.Name], wantObj[v.Name])
		}
	}

	for _, tc := range vec.TamperedDocs {
		if err := Decrypt(bytes.NewReader(tc.Doc), &bytes.Buffer{}, "", vec.PrivateKey); err == nil {
			t.Fatalf("tampered vector %q unexpectedly succeeded", tc.Name)
		}
	}
}

func decodeHexStrict(s string) ([]byte, error) {
	b := make([]byte, len(s)/2)
	_, err := fmt.Sscanf(s, "%x", &b)
	return b, err
}

func BenchmarkCore1700Values(b *testing.B) {
	for _, scheme := range []string{"v1", "v2"} {
		pub, priv, _, err := GenerateKeypairForScheme(scheme)
		if err != nil {
			b.Fatal(err)
		}

		var buf bytes.Buffer
		buf.WriteString("{\n  \"_public_key\": \"" + pub + "\"")
		for i := range 1700 {
			fmt.Fprintf(&buf, ",\n  \"secret_%04d\": \"value-of-secret-number-%04d-0123456789abcdef\"", i, i)
		}
		buf.WriteString("\n}\n")
		plain := buf.Bytes()

		var encrypted bytes.Buffer
		if _, err := Encrypt(bytes.NewReader(plain), &encrypted); err != nil {
			b.Fatal(err)
		}
		encBytes := encrypted.Bytes()

		b.Run(scheme+"/Encrypt_1700", func(b *testing.B) {
			for b.Loop() {
				var out bytes.Buffer
				if _, err := Encrypt(bytes.NewReader(plain), &out); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(len(encBytes)), "bytes/file")
			b.ReportMetric(float64(len(encBytes)-len(plain))/1700.0, "overhead_B/val")
		})

		b.Run(scheme+"/Decrypt_1700", func(b *testing.B) {
			for b.Loop() {
				var out bytes.Buffer
				if err := Decrypt(bytes.NewReader(encBytes), &out, "", priv); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(len(encBytes)), "bytes/file")
		})
	}
}

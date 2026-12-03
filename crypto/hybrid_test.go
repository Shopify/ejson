package crypto

import (
	"bytes"
	"encoding/hex"
	"strings"
	"sync"
	"testing"
)

func TestHybridKeypairAndKeyID(t *testing.T) {
	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}

	if pub.Version() != SchemaVersionHybrid || priv.Version() != SchemaVersionHybrid {
		t.Fatalf("unexpected versions: pub=%d priv=%d", pub.Version(), priv.Version())
	}
	if !strings.HasPrefix(pub.String(), "v2:") {
		t.Fatalf("public key should start with v2:, got %q", pub.String()[:16])
	}
	if len(pub.Bytes()) != 1665 {
		t.Fatalf("expected 1665-byte MLKEM1024-P384 pubkey, got %d", len(pub.Bytes()))
	}

	// KeyID must be "ejv2-" + 96 lowercase hex chars (SHA-384 = 101 chars total).
	keyID := pub.KeyID()
	if !strings.HasPrefix(keyID, HybridKeyIDPrefix) || len(keyID) != 101 {
		t.Fatalf("expected 101-char ejv2-<sha384> key ID, got len=%d (%q)", len(keyID), keyID)
	}
	hexPart := strings.TrimPrefix(keyID, HybridKeyIDPrefix)
	if _, err := hex.DecodeString(hexPart); err != nil || hexPart != strings.ToLower(hexPart) {
		t.Fatalf("key ID digest must be lowercase hex, got %q", hexPart)
	}

	// Private key is the compact 32-byte RFC 9180 seed as 64 lowercase hex chars.
	if len(priv.String()) != 64 || len(priv.Seed()) != 32 {
		t.Fatalf("expected 64-hex / 32-byte seed private key, got len=%d", len(priv.String()))
	}

	parsedPub, err := ParsePublicKeyString(pub.String())
	if err != nil {
		t.Fatalf("ParsePublicKeyString: %v", err)
	}
	if parsedPub.String() != pub.String() || parsedPub.KeyID() != pub.KeyID() {
		t.Fatal("parsed public key mismatch")
	}

	parsedPriv, err := ParsePrivateKeyForPublic(parsedPub, []byte(priv.String()+"\n"))
	if err != nil {
		t.Fatalf("ParsePrivateKeyForPublic: %v", err)
	}
	if parsedPriv.String() != priv.String() {
		t.Fatal("parsed private key mismatch")
	}

	// Mismatched public/private keypair must fail closed.
	otherPub, _, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePrivateKeyForPublic(otherPub, []byte(priv.String())); err == nil {
		t.Fatal("expected mismatch error when parsing private key against different public key")
	}

	// Random v1 private key must not match a v2 public key.
	var legacy Keypair
	if err := legacy.Generate(); err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePrivateKeyForPublic(pub, []byte(legacy.PrivateString())); err == nil {
		t.Fatal("expected unrelated 64-hex key to fail public-key match check")
	}
}

func TestHybridSingleSessionAndConcurrency(t *testing.T) {
	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}

	enc, err := NewHybridEncrypter(pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := enc.Session(); ok {
		t.Fatal("session should not be created before encrypting plaintext")
	}

	// Encrypt 32 values concurrently (as json.Walker does).
	const n = 32
	ciphertexts := make([][]byte, n)
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ct, err := enc.Encrypt([]byte("secret-value-" + string(rune('a'+idx%26))))
			if err != nil {
				errs <- err
				return
			}
			ciphertexts[idx] = ct
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent encrypt: %v", err)
	}

	sess, ok := enc.Session()
	if !ok {
		t.Fatal("expected single HPKE session after encrypting values")
	}
	if len(sess.ID) != 32 || len(sess.Enc) != hybridEncapKeyBytes {
		t.Fatalf("unexpected session dimensions: id=%d enc=%d", len(sess.ID), len(sess.Enc))
	}
	for i, ct := range ciphertexts {
		if !IsBoxedMessage(ct) {
			t.Fatalf("ct[%d] not recognized as boxed message: %s", i, ct)
		}
		if !strings.HasPrefix(string(ct), "EJ[2:"+sess.ID+":") {
			t.Fatalf("ct[%d] did not reference session %s: %s", i, sess.ID, ct)
		}
	}

	// Re-encrypting already-boxed v2 values must be a no-op and record the referenced session.
	enc2, err := NewHybridEncrypter(pub)
	if err != nil {
		t.Fatal(err)
	}
	unchanged, err := enc2.Encrypt(ciphertexts[0])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(unchanged, ciphertexts[0]) {
		t.Fatal("already-boxed v2 message was modified")
	}
	if _, ok := enc2.Session(); ok {
		t.Fatal("no-op session should not create a new HPKE session")
	}
	if _, ok := enc2.ReferencedSessions()[sess.ID]; !ok {
		t.Fatal("existing session ID was not recorded in ReferencedSessions")
	}

	// Decrypt all 32 values with one HybridDecrypter.
	dec, err := NewHybridDecrypter(priv, []Session{sess})
	if err != nil {
		t.Fatal(err)
	}
	for i, ct := range ciphertexts {
		pt, err := dec.Decrypt(ct)
		if err != nil {
			t.Fatalf("decrypt[%d]: %v", i, err)
		}
		want := "secret-value-" + string(rune('a'+i%26))
		if string(pt) != want {
			t.Fatalf("decrypt[%d] = %q, want %q", i, pt, want)
		}
	}
}

func TestHybridRejectionsAndNonceReuse(t *testing.T) {
	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	enc, err := NewHybridEncrypter(pub)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := enc.Encrypt([]byte("top-secret"))
	if err != nil {
		t.Fatal(err)
	}
	sess, _ := enc.Session()
	sid, counter, box, err := loadHybridBoxedMessage(ct)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Tamper ciphertext byte.
	badBox := append([]byte(nil), box...)
	badBox[len(badBox)-1] ^= 0xff
	dec1, _ := NewHybridDecrypter(priv, []Session{sess})
	if _, err := dec1.Decrypt(dumpHybridBoxedMessage(sid, counter, badBox)); err != ErrDecryptionFailed {
		t.Fatalf("tampered ciphertext: got %v, want ErrDecryptionFailed", err)
	}

	// 2. Duplicate (sid, n) nonce within the same document must be refused.
	decDup, _ := NewHybridDecrypter(priv, []Session{sess})
	if _, err := decDup.Decrypt(ct); err != nil {
		t.Fatalf("first decrypt failed: %v", err)
	}
	if _, err := decDup.Decrypt(ct); err == nil || !strings.Contains(err.Error(), "duplicate v2 nonce") {
		t.Fatalf("reused (sid, n): got %v, want duplicate v2 nonce error", err)
	}

	// 3. Changing counter n violates both nonce and AAD binding.
	decCounter, _ := NewHybridDecrypter(priv, []Session{sess})
	if _, err := decCounter.Decrypt(dumpHybridBoxedMessage(sid, counter+1, box)); err != ErrDecryptionFailed {
		t.Fatalf("changed counter: got %v, want ErrDecryptionFailed", err)
	}

	// 4. Transplanting value to another valid session fails AAD/key check.
	enc2, _ := NewHybridEncrypter(pub)
	if _, err := enc2.Encrypt([]byte("other")); err != nil {
		t.Fatal(err)
	}
	sess2, _ := enc2.Session()
	decTransplant, _ := NewHybridDecrypter(priv, []Session{sess, sess2})
	if _, err := decTransplant.Decrypt(dumpHybridBoxedMessage(sess2.ID, counter, box)); err != ErrDecryptionFailed {
		t.Fatalf("cross-session transplant: got %v, want ErrDecryptionFailed", err)
	}

	// 5. Missing session field fails.
	decMissing, _ := NewHybridDecrypter(priv, nil)
	if _, err := decMissing.Decrypt(ct); err == nil {
		t.Fatal("expected error for missing session")
	}

	// 6. Wrong private key fails HPKE decapsulation.
	_, otherPriv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	decWrongKey, _ := NewHybridDecrypter(otherPriv, []Session{sess})
	if _, err := decWrongKey.Decrypt(ct); err != ErrDecryptionFailed {
		t.Fatalf("wrong private key: got %v, want ErrDecryptionFailed", err)
	}

	// 7. EJ[1:...] value refused by v2 encrypter and decrypter.
	var legacyKP Keypair
	_ = legacyKP.Generate()
	var ephKP Keypair
	_ = ephKP.Generate()
	v1CT, err := ephKP.Encrypter(legacyKP.Public).Encrypt([]byte("v1-secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := enc.Encrypt(v1CT); err == nil {
		t.Fatal("v2 encrypter must refuse EJ[1:...] value")
	}
	decV1, _ := NewHybridDecrypter(priv, []Session{sess})
	if _, err := decV1.Decrypt(v1CT); err == nil {
		t.Fatal("v2 decrypter must refuse EJ[1:...] value")
	}

	// 8. Empty plaintext round-trips cleanly.
	emptyCT, err := enc.Encrypt([]byte(""))
	if err != nil {
		t.Fatal(err)
	}
	decEmpty, _ := NewHybridDecrypter(priv, []Session{sess})
	gotEmpty, err := decEmpty.Decrypt(emptyCT)
	if err != nil || len(gotEmpty) != 0 {
		t.Fatalf("decrypt empty: got %q, err=%v", gotEmpty, err)
	}
}

func TestDeterministicDeriveKeypairAndSession(t *testing.T) {
	ikm := bytes.Repeat([]byte{0x42}, 64)
	pub1, priv1, err := DeriveHybridKeypair(ikm)
	if err != nil {
		t.Fatal(err)
	}
	pub2, priv2, err := DeriveHybridKeypair(ikm)
	if err != nil {
		t.Fatal(err)
	}
	if pub1.String() != pub2.String() || priv1.String() != priv2.String() {
		t.Fatal("DeriveHybridKeypair is not deterministic")
	}

	sess, dek, err := NewHybridSession(pub1)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseSession(sess.ID, sess.EncBase64())
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenHybridSession(priv1, parsed)
	if err != nil || !bytes.Equal(opened, dek) {
		t.Fatalf("OpenHybridSession mismatch: err=%v", err)
	}

	// Mismatched session ID vs encapsulation hash must be rejected by ParseSession.
	badID := strings.Repeat("0", 32)
	if badID == sess.ID {
		badID = strings.Repeat("1", 32)
	}
	if _, err := ParseSession(badID, sess.EncBase64()); err == nil {
		t.Fatal("ParseSession must reject session id that does not match SHA-384(enc)[:16]")
	}
}

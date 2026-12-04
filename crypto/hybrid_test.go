package crypto

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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

	// 9. Non-canonical version strings (e.g. EJ[02:...], EJ[+2:...]) are refused
	// on decrypt and treated as plaintext on encrypt.
	for _, prefix := range []string{"EJ[02:", "EJ[+2:"} {
		nonCanonical := []byte(prefix + strings.TrimPrefix(string(ct), "EJ[2:"))
		decNonCanonical, _ := NewHybridDecrypter(priv, []Session{sess})
		if _, err := decNonCanonical.Decrypt(nonCanonical); err == nil {
			t.Fatalf("Decrypt accepted non-canonical %s", prefix)
		}
		encNC, err := NewHybridEncrypter(pub)
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := encNC.Encrypt(nonCanonical)
		if err != nil {
			t.Fatalf("Encrypt(%s): %v", prefix, err)
		}
		if bytes.Equal(sealed, nonCanonical) {
			t.Fatalf("Encrypt retained non-canonical %s instead of sealing it", prefix)
		}
		sessNC, _ := encNC.Session()
		decNC, _ := NewHybridDecrypter(priv, []Session{sessNC})
		got, err := decNC.Decrypt(sealed)
		if err != nil || !bytes.Equal(got, nonCanonical) {
			t.Fatalf("round-trip non-canonical %s: got %q err=%v", prefix, got, err)
		}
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

// The known-answer ciphertexts must come out of the encrypter that writes
// documents, so the session is fixed but nonce, AAD, counter allocation and
// envelope formatting are all the production code.
func TestHybridKnownAnswerEncryption(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "v2_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		KeyDeriveIKM  string `json:"key_derive_ikm_hex"`
		SessionID     string `json:"session_id"`
		SessionEncB64 string `json:"session_enc_b64"`
		DataKeyHex    string `json:"data_key_hex"`
		Values        []struct {
			Name       string `json:"name"`
			Counter    uint64 `json:"n"`
			Plaintext  string `json:"plaintext"`
			Ciphertext string `json:"ciphertext"`
		} `json:"values"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}
	if len(vec.Values) == 0 {
		t.Fatal("no value vectors")
	}
	ikm, err := hex.DecodeString(vec.KeyDeriveIKM)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := DeriveHybridKeypair(ikm)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := ParseSession(vec.SessionID, vec.SessionEncB64)
	if err != nil {
		t.Fatal(err)
	}
	dek, err := hex.DecodeString(vec.DataKeyHex)
	if err != nil {
		t.Fatal(err)
	}

	enc, err := NewHybridEncrypter(pub)
	if err != nil {
		t.Fatal(err)
	}
	enc.once.Do(func() { enc.initErr = enc.useSession(sess, dek) })

	for i, v := range vec.Values {
		if v.Counter != uint64(i) {
			t.Fatalf("value %s has counter %d, want vectors in counter order", v.Name, v.Counter)
		}
		got, err := enc.EncryptPlaintext([]byte(v.Plaintext))
		if err != nil {
			t.Fatalf("EncryptPlaintext(%s): %v", v.Name, err)
		}
		if string(got) != v.Ciphertext {
			t.Fatalf("value %s ciphertext mismatch:\ngot:  %s\nwant: %s", v.Name, got, v.Ciphertext)
		}
	}
	if got, ok := enc.Session(); !ok || got.ID != vec.SessionID {
		t.Fatalf("encrypter reported session %q (ok=%v), want %q", got.ID, ok, vec.SessionID)
	}
}

func TestLegacyEncryptPlaintextAlwaysSeals(t *testing.T) {
	var recipient, ephemeral Keypair
	if err := recipient.Generate(); err != nil {
		t.Fatal(err)
	}
	if err := ephemeral.Generate(); err != nil {
		t.Fatal(err)
	}
	enc := ephemeral.Encrypter(recipient.Public)

	boxed, err := enc.Encrypt([]byte("synthetic"))
	if err != nil {
		t.Fatal(err)
	}
	if again, err := enc.Encrypt(boxed); err != nil || !bytes.Equal(again, boxed) {
		t.Fatalf("Encrypt must leave a boxed message alone: %s (err=%v)", again, err)
	}

	sealed, err := enc.EncryptPlaintext(boxed)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(sealed, boxed) {
		t.Fatal("EncryptPlaintext returned a boxed-looking message unsealed")
	}
	opened, err := recipient.Decrypter().Decrypt(sealed)
	if err != nil || !bytes.Equal(opened, boxed) {
		t.Fatalf("decrypted %q (err=%v), want the original literal", opened, err)
	}
}

// Encrypt keeps an existing EJ[2:...] value without the private key. It must
// refuse the ones HybridDecrypter is bound to refuse, and nothing else.
func TestHybridEncrypterRefusesUnreadableRetainedValues(t *testing.T) {
	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	newEncrypter := func(t *testing.T) *HybridEncrypter {
		t.Helper()
		enc, err := NewHybridEncrypter(pub)
		if err != nil {
			t.Fatal(err)
		}
		return enc
	}
	// seal returns one session and a value for each plaintext, in counter order.
	seal := func(t *testing.T, plaintexts ...string) (Session, [][]byte) {
		t.Helper()
		enc := newEncrypter(t)
		values := make([][]byte, len(plaintexts))
		for i, plaintext := range plaintexts {
			value, err := enc.EncryptPlaintext([]byte(plaintext))
			if err != nil {
				t.Fatal(err)
			}
			values[i] = value
		}
		sess, ok := enc.Session()
		if !ok {
			t.Fatal("no session")
		}
		if got := enc.aead.Overhead(); got != hybridTagSize {
			t.Fatalf("hybridTagSize is %d, AES-GCM tag is %d bytes", hybridTagSize, got)
		}
		return sess, values
	}
	sessA, valuesA := seal(t, "synthetic-a0", "synthetic-a1", "")
	sessB, valuesB := seal(t, "synthetic-b0")

	t.Run("duplicate_pair", func(t *testing.T) {
		_, _, otherBox, err := loadHybridBoxedMessage(valuesA[1])
		if err != nil {
			t.Fatal(err)
		}
		for name, second := range map[string][]byte{
			"byte_identical":       valuesA[0],
			"different_ciphertext": dumpHybridBoxedMessage(sessA.ID, 0, otherBox),
		} {
			t.Run(name, func(t *testing.T) {
				enc := newEncrypter(t)
				if _, err := enc.Encrypt(valuesA[0]); err != nil {
					t.Fatalf("first occurrence: %v", err)
				}
				_, err := enc.Encrypt(second)
				if want := "duplicate v2 nonce (" + sessA.ID + ":0)"; err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("got error %v, want one containing %q", err, want)
				}

				// The reader refuses the same pair of values.
				dec, err := NewHybridDecrypter(priv, []Session{sessA})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := dec.Decrypt(valuesA[0]); err != nil {
					t.Fatalf("first occurrence: %v", err)
				}
				if _, err := dec.Decrypt(second); err == nil || !strings.Contains(err.Error(), "duplicate v2 nonce") {
					t.Fatalf("reader accepted the repeated pair: %v", err)
				}
			})
		}
	})

	t.Run("distinct_pairs_are_kept", func(t *testing.T) {
		enc := newEncrypter(t)
		// valuesA[0] and valuesB[0] share counter 0 under different sessions.
		for _, value := range append(append([][]byte{}, valuesA...), valuesB...) {
			if got, err := enc.Encrypt(value); err != nil || !bytes.Equal(got, value) {
				t.Fatalf("Encrypt(%s) = %s (err=%v), want it unchanged", value, got, err)
			}
		}
		if _, ok := enc.Session(); ok {
			t.Fatal("retaining values created a session")
		}
		referenced := enc.ReferencedSessions()
		if _, ok := referenced[sessA.ID]; !ok || len(referenced) != 2 {
			t.Fatalf("referenced sessions: %v", referenced)
		}
		if _, ok := referenced[sessB.ID]; !ok {
			t.Fatalf("referenced sessions: %v", referenced)
		}
	})

	t.Run("ciphertext_shorter_than_tag", func(t *testing.T) {
		_, _, box, err := loadHybridBoxedMessage(valuesA[0])
		if err != nil {
			t.Fatal(err)
		}
		for name, short := range map[string][]byte{
			"one_byte":           dumpHybridBoxedMessage(sessA.ID, 0, box[:1]),
			"one_short_of_a_tag": dumpHybridBoxedMessage(sessA.ID, 0, box[:hybridTagSize-1]),
		} {
			t.Run(name, func(t *testing.T) {
				// Still structurally a v2 value: only retaining it is refused.
				if !IsHybridBoxedMessage(short) {
					t.Fatalf("%s is no longer recognized as a v2 value", short)
				}
				enc := newEncrypter(t)
				_, err := enc.Encrypt(short)
				if want := "truncated v2 value (" + sessA.ID + ":0)"; err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("got error %v, want one containing %q", err, want)
				}
				if _, ok := enc.Session(); ok {
					t.Fatal("the refused value was sealed as plaintext")
				}

				dec, err := NewHybridDecrypter(priv, []Session{sessA})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := dec.Decrypt(short); err != ErrDecryptionFailed {
					t.Fatalf("reader: got %v, want ErrDecryptionFailed", err)
				}

				// As known plaintext it is sealed like any other string.
				sealed, err := enc.EncryptPlaintext(short)
				if err != nil || bytes.Equal(sealed, short) {
					t.Fatalf("EncryptPlaintext(%s) = %s (err=%v), want it sealed", short, sealed, err)
				}
				sess, _ := enc.Session()
				dec, err = NewHybridDecrypter(priv, []Session{sess})
				if err != nil {
					t.Fatal(err)
				}
				if opened, err := dec.Decrypt(sealed); err != nil || !bytes.Equal(opened, short) {
					t.Fatalf("decrypted %q (err=%v), want the original literal", opened, err)
				}
			})
		}
	})

	t.Run("exact_tag_length_is_an_empty_string", func(t *testing.T) {
		empty := valuesA[2]
		_, _, box, err := loadHybridBoxedMessage(empty)
		if err != nil {
			t.Fatal(err)
		}
		if len(box) != hybridTagSize {
			t.Fatalf("empty plaintext sealed to %d bytes, want %d", len(box), hybridTagSize)
		}
		if got, err := newEncrypter(t).Encrypt(empty); err != nil || !bytes.Equal(got, empty) {
			t.Fatalf("Encrypt(%s) = %s (err=%v), want it unchanged", empty, got, err)
		}
		dec, err := NewHybridDecrypter(priv, []Session{sessA})
		if err != nil {
			t.Fatal(err)
		}
		if opened, err := dec.Decrypt(empty); err != nil || len(opened) != 0 {
			t.Fatalf("decrypted %q (err=%v), want an empty string", opened, err)
		}
	})

	// json.Walker runs the action for every value on its own goroutine.
	t.Run("concurrent", func(t *testing.T) {
		const pairs = 64
		plaintexts := make([]string, pairs)
		for i := range plaintexts {
			plaintexts[i] = "synthetic"
		}
		_, values := seal(t, plaintexts...)

		enc := newEncrypter(t)
		refused := make([]atomic.Int32, pairs)
		var wg sync.WaitGroup
		for i := range pairs * 2 {
			wg.Add(2)
			go func() {
				defer wg.Done()
				if _, err := enc.Encrypt(values[i%pairs]); err != nil {
					refused[i%pairs].Add(1)
				}
			}()
			go func() {
				defer wg.Done()
				if _, err := enc.Encrypt([]byte("synthetic-new")); err != nil {
					t.Errorf("new plaintext: %v", err)
				}
			}()
		}
		wg.Wait()
		for i := range refused {
			if got := refused[i].Load(); got != 1 {
				t.Fatalf("value %d was refused %d times out of 2, want exactly once", i, got)
			}
		}
	})
}

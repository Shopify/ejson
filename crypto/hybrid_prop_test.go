package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

func genHexSID() *rapid.Generator[string] {
	return rapid.StringMatching(`[0-9a-f]{32}`)
}

func genAdversarialEnvelope() *rapid.Generator[string] {
	validV2 := rapid.Custom(func(t *rapid.T) string {
		sid := genHexSID().Draw(t, "sid")
		n := rapid.Uint64().Draw(t, "n")
		ct := rapid.SliceOfN(rapid.Byte(), 1, 64).Draw(t, "ct")
		return string(dumpHybridBoxedMessage(sid, n, ct))
	})
	nonCanonicalV2 := rapid.Custom(func(t *rapid.T) string {
		prefix := rapid.SampledFrom([]string{"02", "+2", "002", "-2", "0", "01", "+1"}).Draw(t, "ver")
		sid := genHexSID().Draw(t, "sid")
		counter := rapid.SampledFrom([]string{"0", "1", "01", "00", "+1", "-1", ""}).Draw(t, "counter")
		ct := rapid.SliceOfN(rapid.Byte(), 1, 32).Draw(t, "ct")
		return "EJ[" + prefix + ":" + sid + ":" + counter + ":" + base64.StdEncoding.EncodeToString(ct) + "]"
	})
	badV2Fields := rapid.Custom(func(t *rapid.T) string {
		sid := rapid.OneOf(
			genHexSID(),
			rapid.StringMatching(`[0-9A-F]{32}`),
			rapid.StringMatching(`[0-9a-f]{0,31}`),
			rapid.String(),
		).Draw(t, "sid")
		counter := rapid.OneOf(
			rapid.StringMatching(`0|[1-9][0-9]{0,6}`),
			rapid.StringMatching(`0[0-9]{1,3}`),
			rapid.String(),
		).Draw(t, "counter")
		body := rapid.OneOf(
			rapid.String(),
			rapid.Just("AA\nAA"),
			rapid.Just("AA\rAA"),
			rapid.Just("not-b64!!"),
			rapid.Just(""),
		).Draw(t, "body")
		return "EJ[2:" + sid + ":" + counter + ":" + body + "]"
	})
	legacyLike := rapid.Custom(func(t *rapid.T) string {
		ver := rapid.SampledFrom([]string{"0", "1", "2", "9", "01", "+1"}).Draw(t, "ver")
		f1 := rapid.StringMatching(`[A-Za-z0-9+=/]{43,45}`).Draw(t, "f1")
		f2 := rapid.StringMatching(`[A-Za-z0-9+=/]{31,33}`).Draw(t, "f2")
		f3 := rapid.StringN(0, 24, 24).Draw(t, "f3")
		return "EJ[" + ver + ":" + f1 + ":" + f2 + ":" + f3 + "]"
	})
	return rapid.OneOf(validV2, nonCanonicalV2, badV2Fields, legacyLike, rapid.String())
}

func TestPropBoxedEnvelopeCanonicalParsing(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		s := genAdversarialEnvelope().Draw(t, "envelope")
		b := []byte(s)

		legacy := isLegacyBoxedMessage(b)
		hybrid := IsHybridBoxedMessage(b)
		if legacy && hybrid {
			t.Fatalf("legacy and hybrid boxed classifiers overlap on %q", s)
		}
		if IsBoxedMessage(b) != (legacy || hybrid) {
			t.Fatalf("IsBoxedMessage(%q) != legacy(%v) || hybrid(%v)", s, legacy, hybrid)
		}

		sid, ok := HybridBoxedSessionID(b)
		if ok != hybrid {
			t.Fatalf("HybridBoxedSessionID(%q) ok=%v, IsHybridBoxedMessage=%v", s, ok, hybrid)
		}
		loadedSID, _, _, loadErr := loadHybridBoxedMessage(b)
		if (loadErr == nil) != hybrid {
			t.Fatalf("loadHybridBoxedMessage(%q) err=%v, IsHybridBoxedMessage=%v", s, loadErr, hybrid)
		}
		if hybrid && sid != loadedSID {
			t.Fatalf("session ID mismatch: %q != %q", sid, loadedSID)
		}

		if ver, err := BoxedMessageVersion(b); err == nil {
			if ver < 1 {
				t.Fatalf("BoxedMessageVersion(%q) returned non-positive version %d", s, ver)
			}
			wantPrefix := "EJ[" + strconv.Itoa(ver) + ":"
			if !strings.HasPrefix(s, wantPrefix) || !strings.HasSuffix(s, "]") {
				t.Fatalf("BoxedMessageVersion(%q) accepted non-canonical version %d", s, ver)
			}
		} else if hybrid {
			t.Fatalf("IsHybridBoxedMessage(%q) true but BoxedMessageVersion failed: %v", s, err)
		}
	})
}

func TestPropHybridEnvelopeRoundTripAndNonCanonicalRejection(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		sid := genHexSID().Draw(t, "sid")
		n := rapid.Uint64().Draw(t, "n")
		ct := rapid.SliceOfN(rapid.Byte(), 1, 128).Draw(t, "ct")

		wire := dumpHybridBoxedMessage(sid, n, ct)
		if !IsHybridBoxedMessage(wire) || !IsBoxedMessage(wire) || isLegacyBoxedMessage(wire) {
			t.Fatalf("unexpected classification for canonical v2 message %q", wire)
		}
		gotSID, gotN, gotCT, err := loadHybridBoxedMessage(wire)
		if err != nil {
			t.Fatalf("loadHybridBoxedMessage failed: %v", err)
		}
		if gotSID != sid || gotN != n || !bytes.Equal(gotCT, ct) {
			t.Fatalf("round-trip mismatch: got (%q, %d, %x), want (%q, %d, %x)", gotSID, gotN, gotCT, sid, n, ct)
		}

		// Non-canonical versions must be rejected by every parser.
		for _, badPrefix := range []string{"EJ[02:", "EJ[+2:", "EJ[-2:"} {
			bad := []byte(badPrefix + strings.TrimPrefix(string(wire), "EJ[2:"))
			if IsHybridBoxedMessage(bad) {
				t.Fatalf("IsHybridBoxedMessage accepted %q", bad)
			}
			if _, ok := HybridBoxedSessionID(bad); ok {
				t.Fatalf("HybridBoxedSessionID accepted %q", bad)
			}
			if _, err := BoxedMessageVersion(bad); err == nil {
				t.Fatalf("BoxedMessageVersion accepted %q", bad)
			}
			if _, _, _, err := loadHybridBoxedMessage(bad); err == nil {
				t.Fatalf("loadHybridBoxedMessage accepted %q", bad)
			}
		}

		// Non-canonical counters, uppercase SIDs, and embedded newlines in base64 must fail.
		b64 := base64.StdEncoding.EncodeToString(ct)
		malformed := []string{
			"EJ[2:" + sid + ":0" + strconv.FormatUint(n, 10) + ":" + b64 + "]",
			"EJ[2:" + sid + ":+" + strconv.FormatUint(n, 10) + ":" + b64 + "]",
			"EJ[2:" + sid + ":" + strconv.FormatUint(n, 10) + ":" + b64[:1] + "\n" + b64[1:] + "]",
			"EJ[2:" + sid + ":" + strconv.FormatUint(n, 10) + ":" + b64[:1] + "\r" + b64[1:] + "]",
		}
		if upper := strings.ToUpper(sid); upper != sid {
			malformed = append(malformed, "EJ[2:"+upper+":"+strconv.FormatUint(n, 10)+":"+b64+"]")
		}
		for _, bad := range malformed {
			if IsHybridBoxedMessage([]byte(bad)) {
				t.Fatalf("IsHybridBoxedMessage accepted malformed %q", bad)
			}
			if _, _, _, err := loadHybridBoxedMessage([]byte(bad)); err == nil {
				t.Fatalf("loadHybridBoxedMessage accepted malformed %q", bad)
			}
		}
	})
}

func TestPropHybridKeypairAndSessionInvariants(t *testing.T) {
	t.Parallel()
	// Derive one session once to test ParseSession mutations without repeated HPKE encaps.
	basePub, _, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	baseSess, _, err := NewHybridSession(basePub)
	if err != nil {
		t.Fatal(err)
	}
	baseEncB64 := baseSess.EncBase64()

	rapid.Check(t, func(t *rapid.T) {
		ikm := rapid.SliceOfN(rapid.Byte(), 32, 64).Draw(t, "ikm")
		pub, priv, err := DeriveHybridKeypair(ikm)
		if err != nil {
			t.Fatalf("DeriveHybridKeypair: %v", err)
		}
		pub2, priv2, err := DeriveHybridKeypair(ikm)
		if err != nil {
			t.Fatalf("DeriveHybridKeypair repeat: %v", err)
		}
		if pub.String() != pub2.String() || priv.String() != priv2.String() || pub.KeyID() != pub2.KeyID() {
			t.Fatal("DeriveHybridKeypair not deterministic")
		}
		if !strings.HasPrefix(pub.String(), HybridPublicKeyPrefix) || len(pub.Bytes()) != hybridEncapKeyBytes {
			t.Fatalf("unexpected pubkey format: len=%d", len(pub.Bytes()))
		}
		if !strings.HasPrefix(pub.KeyID(), HybridKeyIDPrefix) || len(pub.KeyID()) != 101 || pub.KeyID() != strings.ToLower(pub.KeyID()) {
			t.Fatalf("unexpected KeyID %q", pub.KeyID())
		}

		// Public key round-trips canonically and rejects whitespace / embedded newlines.
		parsed, err := ParsePublicKeyString(pub.String())
		if err != nil || parsed.String() != pub.String() || parsed.KeyID() != pub.KeyID() {
			t.Fatalf("ParsePublicKeyString round-trip failed: %v", err)
		}
		if _, err := ParsePublicKeyString(" " + pub.String()); err == nil {
			t.Fatal("ParsePublicKeyString accepted leading whitespace")
		}
		if _, err := ParsePublicKeyString(pub.String() + "\n"); err == nil {
			t.Fatal("ParsePublicKeyString accepted trailing newline")
		}
		if _, err := ParseHybridPublicKeyString(pub.String()[:10] + "\n" + pub.String()[10:]); err == nil {
			t.Fatal("ParseHybridPublicKeyString accepted embedded newline")
		}
		if _, err := ParseLegacyPublicKeyString(pub.String()); err == nil {
			t.Fatal("ParseLegacyPublicKeyString accepted v2 public key")
		}

		// Private seed accepts surrounding whitespace and rejects any flipped bit.
		ws := rapid.SampledFrom([]string{"", "\n", " \t", "\r\n"}).Draw(t, "ws")
		if _, err := ParsePrivateKeyForPublic(pub, []byte(ws+priv.String()+ws)); err != nil {
			t.Fatalf("ParsePrivateKeyForPublic with whitespace %q failed: %v", ws, err)
		}
		badSeed := priv.Seed()
		bit := rapid.IntRange(0, len(badSeed)*8-1).Draw(t, "seedBit")
		badSeed[bit/8] ^= 1 << (bit % 8)
		if _, err := ParsePrivateKeyForPublic(pub, []byte(hex.EncodeToString(badSeed))); err == nil {
			t.Fatal("ParsePrivateKeyForPublic accepted mismatched seed")
		}

		// Session parsing rejects mismatched IDs and embedded newlines.
		badID := genHexSID().Filter(func(s string) bool { return s != baseSess.ID }).Draw(t, "badSID")
		if _, err := ParseSession(badID, baseEncB64); err == nil {
			t.Fatalf("ParseSession accepted mismatched ID %q", badID)
		}
		split := rapid.IntRange(1, len(baseEncB64)-1).Draw(t, "nlPos")
		if _, err := ParseSession(baseSess.ID, baseEncB64[:split]+"\n"+baseEncB64[split:]); err == nil {
			t.Fatal("ParseSession accepted embedded newline")
		}
	})
}

func TestPropHybridEncryptDecryptRoundTripAndTamper(t *testing.T) {
	t.Parallel()
	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	// Pre-create and open one secondary session once for cross-session transplant tests.
	otherSess, otherDEK, err := NewHybridSession(pub)
	if err != nil {
		t.Fatal(err)
	}
	otherEnc := &HybridEncrypter{}
	if err := otherEnc.useSession(otherSess, otherDEK); err != nil {
		t.Fatal(err)
	}
	otherAEAD := otherEnc.aead

	plaintextGen := rapid.OneOf(
		rapid.SliceOfN(rapid.Byte(), 0, 128),
		rapid.Map(genHexSID(), func(sid string) []byte {
			return []byte("EJ[02:" + sid + ":0:AAAA]")
		}),
		rapid.Map(genHexSID(), func(sid string) []byte {
			return []byte("EJ[+2:" + sid + ":0:AAAA]")
		}),
	)

	rapid.Check(t, func(t *rapid.T) {
		plaintexts := rapid.SliceOfN(plaintextGen, 1, 10).Draw(t, "plaintexts")

		enc, err := NewHybridEncrypter(pub)
		if err != nil {
			t.Fatal(err)
		}
		cts := make([][]byte, len(plaintexts))
		for i, pt := range plaintexts {
			var ct []byte
			if _, err := BoxedMessageVersion(pt); err != nil {
				ct, err = enc.Encrypt(pt)
			} else {
				ct, err = enc.EncryptPlaintext(pt)
			}
			if err != nil {
				t.Fatalf("encrypt[%d]: %v", i, err)
			}
			cts[i] = ct
		}

		sess, ok := enc.Session()
		if !ok {
			t.Fatal("expected session after encrypting values")
		}
		dec, err := NewHybridDecrypter(priv, []Session{sess})
		if err != nil {
			t.Fatal(err)
		}
		// Reuse dec's derived session AEAD for tamper/AAD checks to avoid redundant
		// HPKE decapsulations while exercising full AES-GCM + nonce/AAD checks.
		tamperDec, _ := NewHybridDecrypter(priv, []Session{sess})
		aadDec, _ := NewHybridDecrypter(priv, []Session{sess})
		transplantDec, _ := NewHybridDecrypter(priv, []Session{otherSess})
		transplantDec.aeads[otherSess.ID] = otherAEAD

		seenCounters := make(map[uint64]struct{}, len(cts))
		for i, ct := range cts {
			sid, n, rawCT, err := loadHybridBoxedMessage(ct)
			if err != nil {
				t.Fatalf("loadHybridBoxedMessage[%d]: %v", i, err)
			}
			if sid != sess.ID {
				t.Fatalf("ct[%d] sid=%q != session %q", i, sid, sess.ID)
			}
			if _, dup := seenCounters[n]; dup {
				t.Fatalf("duplicate counter %d within one session", n)
			}
			seenCounters[n] = struct{}{}

			got, err := dec.Decrypt(ct)
			if err != nil {
				t.Fatalf("decrypt[%d]: %v", i, err)
			}
			if !bytes.Equal(got, plaintexts[i]) {
				t.Fatalf("decrypt[%d] mismatch: got %x, want %x", i, got, plaintexts[i])
			}
			if i == 0 {
				tamperDec.aeads[sess.ID] = dec.aeads[sess.ID]
				aadDec.aeads[sess.ID] = dec.aeads[sess.ID]
			}

			// Re-decrypting the same (sid, n) must fail with duplicate nonce.
			if _, err := dec.Decrypt(ct); err == nil {
				t.Fatalf("decrypter accepted duplicate nonce (%s:%d)", sid, n)
			}

			// Flipping one bit in ciphertext must fail authentication.
			bitIdx := rapid.IntRange(0, len(rawCT)*8-1).Draw(t, "flipBit")
			tampered := append([]byte(nil), rawCT...)
			tampered[bitIdx/8] ^= 1 << (bitIdx % 8)
			if _, err := tamperDec.Decrypt(dumpHybridBoxedMessage(sid, n, tampered)); err != ErrDecryptionFailed {
				t.Fatalf("tampered ciphertext bit %d: got %v, want ErrDecryptionFailed", bitIdx, err)
			}

			// Changing counter must violate nonce + AAD binding (distinct altN per i).
			altN := n ^ (1 << 63)
			if _, err := aadDec.Decrypt(dumpHybridBoxedMessage(sid, altN, rawCT)); err != ErrDecryptionFailed {
				t.Fatalf("tampered counter %d->%d: got %v, want ErrDecryptionFailed", n, altN, err)
			}

			// Transplanting value under another valid session must fail authentication.
			if _, err := transplantDec.Decrypt(dumpHybridBoxedMessage(otherSess.ID, n, rawCT)); err != ErrDecryptionFailed {
				t.Fatalf("transplanted ciphertext[%d]: got %v, want ErrDecryptionFailed", i, err)
			}
		}

		// Truncated ciphertext (< 16-byte GCM tag) is refused by both encrypter and decrypter.
		shortLen := rapid.IntRange(1, hybridTagSize-1).Draw(t, "shortLen")
		shortWire := dumpHybridBoxedMessage(sess.ID, 0, bytes.Repeat([]byte{0xab}, shortLen))
		truncEnc, _ := NewHybridEncrypter(pub)
		if _, err := truncEnc.Encrypt(shortWire); err == nil {
			t.Fatalf("encrypter retained %d-byte truncated ciphertext", shortLen)
		}
		if _, ok := truncEnc.Session(); ok {
			t.Fatal("truncated refusal must not create a session")
		}

		// Retaining all values in a fresh encrypter succeeds once, then rejects any repeat.
		retainer, err := NewHybridEncrypter(pub)
		if err != nil {
			t.Fatal(err)
		}
		for i, ct := range cts {
			got, err := retainer.Encrypt(ct)
			if err != nil || !bytes.Equal(got, ct) {
				t.Fatalf("retain[%d]: got %q err=%v", i, got, err)
			}
		}
		if _, ok := retainer.Session(); ok {
			t.Fatal("retaining existing values must not create a new session")
		}
		dupIdx := rapid.IntRange(0, len(cts)-1).Draw(t, "dupIdx")
		if _, err := retainer.Encrypt(cts[dupIdx]); err == nil {
			t.Fatalf("encrypter accepted duplicate retained ciphertext[%d]", dupIdx)
		}
	})
}

package ejson

import (
	"bytes"
	stdjson "encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Ordinary v1 encryption must treat the same strings as already boxed as it
// did before v2 existed, with the single intentional exception that
// structurally valid v2 values (EJ[2:<32-hex>:<n>:<valid-b64>]) are refused to
// enforce strict v1/v2 separation (see TestV1EncryptRefusesValidHybridValues).
// This test only uses the v1 API so that it can be run unchanged against older
// releases.
func TestV1EncryptKeepsLegacyBoxedBoundary(t *testing.T) {
	const (
		field1 = "12345678901234567890123456789012345678901234" // 44 base64 characters
		field2 = "12345678901234567890123456789012"             // 32 base64 characters
	)
	// v1 has always left these alone, without decoding or checking the version digit.
	skipped := []string{
		"EJ[1:" + field1 + ":" + field2 + ":a]",
		"EJ[9:" + field1 + ":" + field2 + ":a]",
	}
	// v1 has always encrypted these, however much they resemble a boxed value.
	sealed := []string{
		"EJ[1:not-a-box]",
		"EJ[1:" + field1[:43] + ":" + field2 + ":a]",
		"EJ[1:" + strings.Repeat("!", 44) + ":" + field2 + ":a]",
		"EJ[1:" + field1 + ":" + field2 + ":]",
		"EJ[1:" + field1 + ":" + field2 + ":a\nb]",
		"EJ[01:" + field1 + ":" + field2 + ":a]",
		"EJ[7:x]",
		"EJ[2:not-a-session:0:x]",
		"EJ[02:0123456789abcdef0123456789abcdef:0:AAAA]",
		"EJ[+2:0123456789abcdef0123456789abcdef:0:AAAA]",
		"EJ[2:0123456789abcdef0123456789abcdef:0:not-b64!!]",
	}

	pub, priv, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	writeDoc := func(t *testing.T, values []string) string {
		var doc strings.Builder
		fmt.Fprintf(&doc, "{\n  \"_public_key\": %q", pub)
		for i, value := range values {
			quoted, err := stdjson.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&doc, ",\n  \"value_%d\": %s", i, quoted)
		}
		doc.WriteString("\n}\n")
		path := filepath.Join(t.TempDir(), "secrets.ejson")
		if err := os.WriteFile(path, []byte(doc.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	encrypt := func(t *testing.T, path string) []byte {
		if _, err := EncryptFileInPlace(path); err != nil {
			t.Fatalf("EncryptFileInPlace: %v", err)
		}
		out, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	t.Run("skipped", func(t *testing.T) {
		path := writeDoc(t, skipped)
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if after := encrypt(t, path); !bytes.Equal(after, before) {
			t.Fatalf("already-boxed values were rewritten:\n%s", after)
		}
	})

	t.Run("sealed", func(t *testing.T) {
		path := writeDoc(t, sealed)
		encrypted := encrypt(t, path)
		var stored map[string]string
		if err := stdjson.Unmarshal(encrypted, &stored); err != nil {
			t.Fatal(err)
		}
		for i, value := range sealed {
			if got := stored[fmt.Sprintf("value_%d", i)]; got == value || !strings.HasPrefix(got, "EJ[1:") {
				t.Errorf("%q was stored as %q, want it encrypted", value, got)
			}
		}

		if again := encrypt(t, path); !bytes.Equal(again, encrypted) {
			t.Fatal("second encrypt changed an already encrypted file")
		}

		decrypted, err := DecryptFile(path, "", priv)
		if err != nil {
			t.Fatalf("DecryptFile: %v", err)
		}
		var plain map[string]string
		if err := stdjson.Unmarshal(decrypted, &plain); err != nil {
			t.Fatal(err)
		}
		for i, value := range sealed {
			if got := plain[fmt.Sprintf("value_%d", i)]; got != value {
				t.Errorf("decrypted %q, want %q", got, value)
			}
		}
	})
}

// TestV1EncryptRefusesValidHybridValues documents the intentional exception to
// legacy v1 sealing: a structurally valid EJ[2:<sid>:<n>:<ct>] value is refused
// rather than double-encrypted, while non-canonical variants like EJ[02:...]
// are sealed as plaintext.
func TestV1EncryptRefusesValidHybridValues(t *testing.T) {
	pub, _, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	doc := fmt.Sprintf("{\n  \"_public_key\": %q,\n  \"value\": \"EJ[2:0123456789abcdef0123456789abcdef:0:c3ludGhldGlj]\"\n}\n", pub)
	path := filepath.Join(t.TempDir(), "secrets.ejson")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = EncryptFileInPlace(path)
	if err == nil || !strings.Contains(err.Error(), "v1 document cannot contain EJ[2:...] values") {
		t.Fatalf("got error %v, want v1/v2 separation refusal", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != doc {
		t.Fatalf("refused file changed:\n%s", after)
	}
}

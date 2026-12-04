package ejson

import (
	"bytes"
	stdjson "encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Shopify/ejson/crypto"
	ejsonjson "github.com/Shopify/ejson/json"
)

// testKey is a throwaway keypair whose private key lives alone in its own keydir.
type testKey struct {
	pub, priv, keydir string
}

func newTestKey(t *testing.T, scheme string) testKey {
	t.Helper()
	pub, priv, keyID, err := GenerateKeypairForScheme(scheme)
	if err != nil {
		t.Fatal(err)
	}
	keydir := t.TempDir()
	if err := os.WriteFile(filepath.Join(keydir, keyID), []byte(priv+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	return testKey{pub: pub, priv: priv, keydir: keydir}
}

func writeTestDoc(t *testing.T, doc string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secrets.ejson")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func readTestDoc(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// decryptedFields decrypts path for key and returns every field except the
// recipient and, for a v2 document, its own session records.
func decryptedFields(t *testing.T, path string, key testKey) map[string]any {
	t.Helper()
	plain, err := DecryptFile(path, key.keydir, "")
	if err != nil {
		t.Fatalf("intended recipient could not decrypt: %v", err)
	}
	var fields map[string]any
	if err := stdjson.Unmarshal(plain, &fields); err != nil {
		t.Fatal(err)
	}
	if fields[ejsonjson.PublicKeyField] != key.pub {
		t.Fatalf("document is addressed to %v, want the intended recipient", fields[ejsonjson.PublicKeyField])
	}
	delete(fields, ejsonjson.PublicKeyField)
	if strings.HasPrefix(key.pub, "v2:") {
		sessions, err := ejsonjson.ExtractSessions(plain)
		if err != nil {
			t.Fatal(err)
		}
		for _, sess := range sessions {
			delete(fields, sess.FieldName())
		}
	}
	return fields
}

func assertCannotDecrypt(t *testing.T, path string, key testKey) {
	t.Helper()
	if _, err := DecryptFile(path, key.keydir, ""); err == nil {
		t.Fatal("previous recipient's keydir can still decrypt")
	}
	if _, err := DecryptFile(path, "", key.priv); err == nil {
		t.Fatal("previous recipient's private key can still decrypt")
	}
}

// assertRefused runs a transformation that must fail and leave path untouched.
func assertRefused(t *testing.T, path string, want error, run func() (int, error)) {
	t.Helper()
	before := readTestDoc(t, path)
	_, err := run()
	if err == nil {
		t.Fatal("expected the input to be refused")
	}
	if want != nil && !errors.Is(err, want) {
		t.Fatalf("got error %q, want %q", err, want)
	}
	if after := readTestDoc(t, path); !bytes.Equal(after, before) {
		t.Fatalf("refused input was modified:\n%s", after)
	}
}

// sealV1 boxes literal for pub without the already-boxed shortcut, to build
// source documents whose plaintext is itself shaped like ciphertext.
func sealV1(t *testing.T, pub, literal string) string {
	t.Helper()
	recipient, err := crypto.ParseLegacyPublicKeyString(pub)
	if err != nil {
		t.Fatal(err)
	}
	var ephemeral crypto.Keypair
	if err := ephemeral.Generate(); err != nil {
		t.Fatal(err)
	}
	boxed, err := ephemeral.Encrypter(recipient.Key).EncryptPlaintext([]byte(literal))
	if err != nil {
		t.Fatal(err)
	}
	return string(boxed)
}

func TestReencryptSealsPlaintextShapedLikeCiphertext(t *testing.T) {
	source := newTestKey(t, "v1")
	unrelated := newTestKey(t, "v1")
	v1Shaped := sealV1(t, unrelated.pub, "synthetic inner value")
	v2Shaped := "EJ[2:0123456789abcdef0123456789abcdef:0:c3ludGhldGlj]"
	doc := fmt.Sprintf("{\n  \"_public_key\": %q,\n  \"_note\": \"synthetic\",\n  \"retries\": 3,\n  \"v1_shaped\": %q,\n  \"nested\": {\"v2_shaped\": %q},\n  \"ordinary\": %q\n}\n",
		source.pub, sealV1(t, source.pub, v1Shaped), sealV1(t, source.pub, v2Shaped), sealV1(t, source.pub, "synthetic value"))

	for _, scheme := range []string{"v1", "v2"} {
		t.Run("to_"+scheme, func(t *testing.T) {
			target := newTestKey(t, scheme)
			path := writeTestDoc(t, doc)
			want := decryptedFields(t, path, source)
			if want["v1_shaped"] != v1Shaped || want["nested"].(map[string]any)["v2_shaped"] != v2Shaped {
				t.Fatalf("fixture does not hold the ciphertext-shaped literals: %#v", want)
			}

			if _, err := ReencryptFileInPlace(path, source.keydir, "", target.pub); err != nil {
				t.Fatalf("ReencryptFileInPlace: %v", err)
			}

			rotated := string(readTestDoc(t, path))
			if strings.Contains(rotated, v1Shaped) || strings.Contains(rotated, v2Shaped) {
				t.Fatalf("decrypted literal was written without being sealed:\n%s", rotated)
			}
			if got := decryptedFields(t, path, target); !reflect.DeepEqual(got, want) {
				t.Fatalf("fields changed during rotation:\ngot:  %#v\nwant: %#v", got, want)
			}
			assertCannotDecrypt(t, path, source)
		})
	}
}

func TestReencryptV1SessionPrefixedFieldsAreApplicationData(t *testing.T) {
	source := newTestKey(t, "v1")
	path := writeTestDoc(t, fmt.Sprintf("{\n  \"_public_key\": %q,\n  \"_ejson_v2_session_owner\": \"synthetic-team\",\n  \"_ejson_v2_session_meta\": {\"token\": \"synthetic-nested\", \"_hint\": \"plain\"},\n  \"password\": \"synthetic-password\"\n}\n", source.pub))
	if _, err := EncryptFileInPlace(path); err != nil {
		t.Fatal(err)
	}
	encrypted := string(readTestDoc(t, path))
	if strings.Contains(encrypted, "synthetic-nested") || !strings.Contains(encrypted, `"_ejson_v2_session_owner": "synthetic-team"`) {
		t.Fatalf("v1 encrypt treated the fields as something other than application data:\n%s", encrypted)
	}
	want := decryptedFields(t, path, source)

	t.Run("v1_to_v2_is_refused", func(t *testing.T) {
		target := newTestKey(t, "v2")
		assertRefused(t, path, ejsonjson.ErrSessionFieldCollision, func() (int, error) {
			return ReencryptFileInPlace(path, source.keydir, "", target.pub)
		})
	})

	t.Run("v1_to_v1_keeps_them", func(t *testing.T) {
		target := newTestKey(t, "v1")
		if _, err := ReencryptFileInPlace(path, source.keydir, "", target.pub); err != nil {
			t.Fatalf("ReencryptFileInPlace: %v", err)
		}
		if rotated := string(readTestDoc(t, path)); strings.Contains(rotated, "synthetic-nested") {
			t.Fatalf("nested secret was written in plaintext:\n%s", rotated)
		}
		if got := decryptedFields(t, path, target); !reflect.DeepEqual(got, want) {
			t.Fatalf("fields changed during rotation:\ngot:  %#v\nwant: %#v", got, want)
		}
		assertCannotDecrypt(t, path, source)
	})
}

func TestReencryptV2RemovesOnlyVerifiedSessions(t *testing.T) {
	source := newTestKey(t, "v2")
	path := writeTestDoc(t, fmt.Sprintf("{\n  \"_public_key\": %q,\n  \"_note\": \"synthetic\",\n  \"enabled\": true,\n  \"password\": \"synthetic-password\"\n}\n", source.pub))
	if _, err := EncryptFileInPlace(path); err != nil {
		t.Fatal(err)
	}
	encrypted := readTestDoc(t, path)
	sessions, err := ejsonjson.ExtractSessions(encrypted)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("expected one session, got %d (err=%v)", len(sessions), err)
	}
	want := decryptedFields(t, path, source)

	for _, scheme := range []string{"v2", "v1"} {
		t.Run("to_"+scheme, func(t *testing.T) {
			target := newTestKey(t, scheme)
			path := writeTestDoc(t, string(encrypted))
			if _, err := ReencryptFileInPlace(path, source.keydir, "", target.pub); err != nil {
				t.Fatalf("ReencryptFileInPlace: %v", err)
			}
			rotated := string(readTestDoc(t, path))
			if strings.Contains(rotated, sessions[0].FieldName()) {
				t.Fatalf("previous session record was kept:\n%s", rotated)
			}
			if got := strings.Count(rotated, crypto.SessionFieldPrefix); got != map[string]int{"v1": 0, "v2": 1}[scheme] {
				t.Fatalf("unexpected number of session records (%d):\n%s", got, rotated)
			}
			if got := decryptedFields(t, path, target); !reflect.DeepEqual(got, want) {
				t.Fatalf("fields changed during rotation:\ngot:  %#v\nwant: %#v", got, want)
			}
			assertCannotDecrypt(t, path, source)
		})
	}

	t.Run("unverified_duplicate_is_refused", func(t *testing.T) {
		field := `"` + sessions[0].FieldName() + `"`
		path := writeTestDoc(t, strings.Replace(string(encrypted), field, field+`: "not-a-session",`+"\n  "+field, 1))
		assertRefused(t, path, ejsonjson.ErrSessionInvalid, func() (int, error) {
			_, err := DecryptFile(path, source.keydir, "")
			return 0, err
		})
		assertRefused(t, path, ejsonjson.ErrSessionInvalid, func() (int, error) {
			return ReencryptFileInPlace(path, source.keydir, "", newTestKey(t, "v2").pub)
		})
	})

	t.Run("valid_duplicate_is_refused", func(t *testing.T) {
		field := fmt.Sprintf("%q: %q", sessions[0].FieldName(), sessions[0].EncBase64())
		path := writeTestDoc(t, strings.Replace(string(encrypted), "{\n", "{\n  "+field+",\n", 1))
		assertRefused(t, path, ejsonjson.ErrSessionDuplicate, func() (int, error) {
			_, err := DecryptFile(path, source.keydir, "")
			return 0, err
		})
		assertRefused(t, path, ejsonjson.ErrSessionDuplicate, func() (int, error) {
			return ReencryptFileInPlace(path, source.keydir, "", newTestKey(t, "v2").pub)
		})
	})
}

func TestReencryptV2RefusesSkippedFieldReferencingRemovedSession(t *testing.T) {
	source := newTestKey(t, "v2")
	otherV2 := newTestKey(t, "v2")
	v1Target := newTestKey(t, "v1")

	seedPath := writeTestDoc(t, fmt.Sprintf("{\n  \"_public_key\": %q,\n  \"password\": \"synthetic-password\"\n}\n", source.pub))
	if _, err := EncryptFileInPlace(seedPath); err != nil {
		t.Fatal(err)
	}
	encrypted := string(readTestDoc(t, seedPath))
	sessions, err := ejsonjson.ExtractSessions([]byte(encrypted))
	if err != nil || len(sessions) != 1 {
		t.Fatalf("expected one session, got %d (err=%v)", len(sessions), err)
	}
	var fields map[string]string
	if err := stdjson.Unmarshal([]byte(encrypted), &fields); err != nil {
		t.Fatal(err)
	}
	ct := fields["password"]
	sid := sessions[0].ID

	// Build documents where a skipped (_-prefixed) field holds an EJ[2:] value
	// pointing at a session that Reencrypt would delete.
	onlyBackup := strings.Replace(encrypted, `"password":`, `"_backup":`, 1)
	withBackup := strings.Replace(encrypted, "\n}\n", fmt.Sprintf(",\n  \"_backup\": %q\n}\n", ct), 1)
	nestedBackup := strings.Replace(encrypted, "\n}\n", fmt.Sprintf(",\n  \"nested\": {\n    \"_backup\": %q\n  }\n}\n", ct), 1)
	arrayBackup := strings.Replace(encrypted, "\n}\n", fmt.Sprintf(",\n  \"_backups\": [%q]\n}\n", ct), 1)

	for _, tc := range []struct {
		name    string
		doc     string
		wantKey string
	}{
		{"only_backup", onlyBackup, "_backup"},
		{"active_and_backup", withBackup, "_backup"},
		{"nested_backup", nestedBackup, "nested._backup"},
		{"array_backup", arrayBackup, "_backups"},
	} {
		for _, mode := range []struct {
			name      string
			targetPub string
		}{
			{"compact", ""},
			{"rotate_v2", otherV2.pub},
			{"downgrade_v1", v1Target.pub},
		} {
			t.Run(tc.name+"/"+mode.name, func(t *testing.T) {
				path := writeTestDoc(t, tc.doc)
				before := readTestDoc(t, path)
				_, err := ReencryptFileInPlace(path, source.keydir, "", mode.targetPub)
				if err == nil {
					t.Fatal("expected ReencryptFileInPlace to refuse dropping a referenced session")
				}
				if !strings.Contains(err.Error(), tc.wantKey) || !strings.Contains(err.Error(), sid) {
					t.Fatalf("error %q should name key %q and session %q", err.Error(), tc.wantKey, sid)
				}
				if strings.Contains(err.Error(), ct) {
					t.Fatalf("refusal error disclosed ciphertext: %q", err.Error())
				}
				if after := readTestDoc(t, path); !bytes.Equal(after, before) {
					t.Fatalf("refused file changed:\n%s", after)
				}
				var out bytes.Buffer
				if _, err := Reencrypt(strings.NewReader(tc.doc), &out, source.keydir, "", mode.targetPub); err == nil || out.Len() != 0 {
					t.Fatalf("Reencrypt wrote %d bytes (err=%v), want refusal without output", out.Len(), err)
				}
			})
		}
	}

	// A skipped field whose EJ[2:...] string does not point at any session in
	// the document (e.g. a documentation example) must not block reencrypt.
	t.Run("unrelated_example_does_not_block", func(t *testing.T) {
		otherSID := strings.Repeat("0", 32)
		if otherSID == sid {
			otherSID = strings.Repeat("1", 32)
		}
		doc := strings.Replace(encrypted, "\n}\n", fmt.Sprintf(",\n  \"_example\": \"EJ[2:%s:0:AAAA]\"\n}\n", otherSID), 1)
		path := writeTestDoc(t, doc)
		if _, err := ReencryptFileInPlace(path, source.keydir, "", otherV2.pub); err != nil {
			t.Fatalf("ReencryptFileInPlace refused unrelated example: %v", err)
		}
		if got := decryptedFields(t, path, otherV2); got["password"] != "synthetic-password" || got["_example"] != fmt.Sprintf("EJ[2:%s:0:AAAA]", otherSID) {
			t.Fatalf("unexpected decrypted fields: %#v", got)
		}
	})
}

func TestReencryptRefusesDuplicatePublicKey(t *testing.T) {
	source := newTestKey(t, "v1")
	other := newTestKey(t, "v1")
	single := writeTestDoc(t, fmt.Sprintf("{\n  \"_public_key\": %q,\n  \"password\": \"synthetic-password\"\n}\n", source.pub))
	if _, err := EncryptFileInPlace(single); err != nil {
		t.Fatal(err)
	}
	encrypted := string(readTestDoc(t, single))

	// The reader uses the last _public_key, so each of these still decrypts for source.
	for name, extra := range map[string]string{
		"repeated":     `"_public_key": "` + other.pub + `"`,
		"escaped_name": `"_public_\u006bey": "` + other.pub + `"`,
	} {
		t.Run(name, func(t *testing.T) {
			path := writeTestDoc(t, strings.Replace(encrypted, "{\n", "{\n  "+extra+",\n", 1))
			if _, err := DecryptFile(path, source.keydir, ""); err != nil {
				t.Fatalf("fixture does not decrypt: %v", err)
			}
			for _, scheme := range []string{"v1", "v2"} {
				assertRefused(t, path, ejsonjson.ErrPublicKeyDuplicate, func() (int, error) {
					return ReencryptFileInPlace(path, source.keydir, "", newTestKey(t, scheme).pub)
				})
			}
		})
	}
}

func TestV2EncryptRefusesValueWithoutSessionRecord(t *testing.T) {
	// Encryption only ever sees the public key.
	pub, _, _, err := GenerateKeypairForScheme("v2")
	if err != nil {
		t.Fatal(err)
	}
	path := writeTestDoc(t, fmt.Sprintf("{\n  \"_public_key\": %q,\n  \"first\": \"synthetic-one\"\n}\n", pub))
	if _, err := EncryptFileInPlace(path); err != nil {
		t.Fatal(err)
	}
	withFirst := readTestDoc(t, path)
	edited := strings.Replace(string(withFirst), "\n}\n", ",\n  \"second\": \"synthetic-two\"\n}\n", 1)
	if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := EncryptFileInPlace(path); err != nil {
		t.Fatal(err)
	}
	complete := readTestDoc(t, path)
	sessions, err := ejsonjson.ExtractSessions(complete)
	if err != nil || len(sessions) != 2 {
		t.Fatalf("expected two sessions, got %d (err=%v)", len(sessions), err)
	}

	// As after a merge that kept every value but lost one side's session record.
	for _, lost := range sessions {
		merged, err := ejsonjson.DeleteTopLevelField(complete, lost.FieldName())
		if err != nil {
			t.Fatal(err)
		}
		for name, doc := range map[string]string{
			"nothing_to_encrypt": string(merged),
			"new_plaintext":      strings.Replace(string(merged), "\n}\n", ",\n  \"third\": \"synthetic-three\"\n}\n", 1),
		} {
			t.Run(name+"_lost_"+lost.ID[:8], func(t *testing.T) {
				path := writeTestDoc(t, doc)
				before := readTestDoc(t, path)
				_, err := EncryptFileInPlace(path)
				if err == nil || !strings.Contains(err.Error(), lost.ID) {
					t.Fatalf("got error %v, want one naming session %s", err, lost.ID)
				}
				if after := readTestDoc(t, path); !bytes.Equal(after, before) {
					t.Fatalf("refused input was modified:\n%s", after)
				}
			})
		}
	}

	// With every record present, the same file is accepted unchanged.
	if _, err := EncryptFileInPlace(path); err != nil {
		t.Fatalf("EncryptFileInPlace: %v", err)
	}
	if after := readTestDoc(t, path); !bytes.Equal(after, complete) {
		t.Fatal("encrypt rewrote a complete, fully encrypted file")
	}
}

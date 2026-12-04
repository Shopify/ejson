package ejson

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/Shopify/ejson/crypto"
	ejsonjson "github.com/Shopify/ejson/json"
)

// The walker tells metadata from secrets by the raw first byte of a field
// name, while the metadata readers decode the name first. A name spelled with
// an escaped leading underscore is therefore metadata to the readers and a
// secret to the walker, which seals its value. v2 encrypt must not report
// success for a document whose recipient or session records were sealed that
// way: nobody could read it back.
func TestV2EncryptRefusesOutputWithUnreadableMetadata(t *testing.T) {
	key := newTestKey(t, "v2")
	plaintext := fmt.Sprintf("{\n  \"_public_key\": %q,\n  \"password\": \"synthetic-password\"\n}\n", key.pub)
	path := writeTestDoc(t, plaintext)
	if _, err := EncryptFileInPlace(path); err != nil {
		t.Fatal(err)
	}
	encrypted := string(readTestDoc(t, path))
	sessions, err := ejsonjson.ExtractSessions([]byte(encrypted))
	if err != nil || len(sessions) != 1 {
		t.Fatalf("expected one session, got %d (err=%v)", len(sessions), err)
	}
	want := decryptedFields(t, path, key)

	escape := func(doc, name string) string {
		t.Helper()
		if !strings.Contains(doc, `"`+name) {
			t.Fatalf("fixture has no field %q", name)
		}
		return strings.Replace(doc, `"`+name, `"\u005f`+name[1:], 1)
	}
	addPlaintext := func(doc string) string {
		return strings.Replace(doc, "\n}\n", ",\n  \"added\": \"synthetic-added\"\n}\n", 1)
	}
	escapedSession := escape(encrypted, sessions[0].FieldName())
	escapedKey := escape(encrypted, ejsonjson.PublicKeyField)

	for _, tc := range []struct {
		name string
		doc  string
		want error
	}{
		{"session_name_nothing_to_encrypt", escapedSession, ejsonjson.ErrSessionInvalid},
		{"session_name_new_plaintext", addPlaintext(escapedSession), ejsonjson.ErrSessionInvalid},
		{"public_key_name_nothing_to_encrypt", escapedKey, ejsonjson.ErrPublicKeyInvalid},
		{"public_key_name_new_plaintext", addPlaintext(escapedKey), ejsonjson.ErrPublicKeyInvalid},
		{"public_key_name_first_encrypt", escape(plaintext, ejsonjson.PublicKeyField), ejsonjson.ErrPublicKeyInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The readers accept the fixture: the escaped name is the real one.
			if pub, err := ejsonjson.ExtractCryptoPublicKey([]byte(tc.doc)); err != nil || pub.String() != key.pub {
				t.Fatalf("fixture is not addressed to the recipient (err=%v)", err)
			}
			if _, err := ejsonjson.ExtractSessions([]byte(tc.doc)); err != nil {
				t.Fatalf("fixture has an invalid session record: %v", err)
			}
			path := writeTestDoc(t, tc.doc)
			assertRefused(t, path, tc.want, func() (int, error) {
				return EncryptFileInPlace(path)
			})
		})
	}

	// Both readers and writers refuse malformed or duplicate session records,
	// even when a later occurrence is valid or the record would be pruned.
	field := fmt.Sprintf("%q", sessions[0].FieldName())
	valid := fmt.Sprintf("%s: %q", field, sessions[0].EncBase64())
	invalid := field + `: "not-a-session"`
	withFirst := func(doc, record string) string {
		return strings.Replace(doc, "{\n", "{\n  "+record+",\n", 1)
	}
	for _, tc := range []struct {
		name string
		doc  string
		want error
	}{
		{"invalid_duplicate_referenced", withFirst(encrypted, invalid), ejsonjson.ErrSessionInvalid},
		{"invalid_duplicate_pruned", withFirst(withFirst(plaintext, valid), invalid), ejsonjson.ErrSessionInvalid},
		{"valid_duplicate_referenced", withFirst(encrypted, valid), ejsonjson.ErrSessionDuplicate},
		{"valid_duplicate_escaped", withFirst(encrypted, escape(valid, sessions[0].FieldName())), ejsonjson.ErrSessionDuplicate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTestDoc(t, tc.doc)
			assertRefused(t, path, tc.want, func() (int, error) {
				return EncryptFileInPlace(path)
			})
			assertRefused(t, path, tc.want, func() (int, error) {
				_, err := DecryptFile(path, key.keydir, "")
				return 0, err
			})
		})
	}

	// A malformed record in the input is refused as before, even though no
	// value refers to it and it would not be in the output.
	t.Run("malformed_unreferenced_session_is_still_refused", func(t *testing.T) {
		field := `"` + crypto.SessionFieldPrefix + strings.Repeat("0", 32) + `": "not-a-session"`
		path := writeTestDoc(t, strings.Replace(addPlaintext(encrypted), "{\n", "{\n  "+field+",\n", 1))
		assertRefused(t, path, ejsonjson.ErrSessionInvalid, func() (int, error) {
			return EncryptFileInPlace(path)
		})
	})

	// The check is on what will be written, not on how names are spelled: a
	// sealed record that no value refers to is pruned like any other, and the
	// result is readable.
	t.Run("unreferenced_escaped_session_is_pruned", func(t *testing.T) {
		stale := sessions[0]
		doc := fmt.Sprintf("{\n  \"_public_key\": %q,\n  %s: %q,\n  \"password\": \"synthetic-password\"\n}\n",
			key.pub, `"\u005f`+stale.FieldName()[1:]+`"`, stale.EncBase64())
		path := writeTestDoc(t, doc)
		if _, err := EncryptFileInPlace(path); err != nil {
			t.Fatalf("EncryptFileInPlace: %v", err)
		}
		out := string(readTestDoc(t, path))
		if strings.Contains(out, stale.ID) {
			t.Fatalf("unreferenced session record was kept:\n%s", out)
		}
		if got := strings.Count(out, crypto.SessionFieldPrefix); got != 1 {
			t.Fatalf("unexpected number of session records (%d):\n%s", got, out)
		}
		if got := decryptedFields(t, path, key); !reflect.DeepEqual(got, want) {
			t.Fatalf("fields changed:\ngot:  %#v\nwant: %#v", got, want)
		}
	})

	// In a v1 document the session prefix is application data, escaped or not.
	t.Run("v1_escaped_session_prefix_is_application_data", func(t *testing.T) {
		v1 := newTestKey(t, "v1")
		path := writeTestDoc(t, fmt.Sprintf("{\n  \"_public_key\": %q,\n  \"\\u005fejson_v2_session_app\": \"synthetic-app-data\",\n  \"password\": \"synthetic-password\"\n}\n", v1.pub))
		if _, err := EncryptFileInPlace(path); err != nil {
			t.Fatalf("EncryptFileInPlace: %v", err)
		}
		if got := strings.Count(string(readTestDoc(t, path)), "EJ[1:"); got != 2 {
			t.Fatalf("expected both values sealed, got %d:\n%s", got, readTestDoc(t, path))
		}
		wantV1 := map[string]any{"_ejson_v2_session_app": "synthetic-app-data", "password": "synthetic-password"}
		if got := decryptedFields(t, path, v1); !reflect.DeepEqual(got, wantV1) {
			t.Fatalf("fields changed:\ngot:  %#v\nwant: %#v", got, wantV1)
		}
	})
}

// v2 documents fail closed on duplicate top-level _public_key fields for
// encrypt, decrypt, and reencrypt alike, including escaped key spellings and
// mixed v1/v2 duplicates.
func TestV2RefusesDuplicatePublicKey(t *testing.T) {
	v2 := newTestKey(t, "v2")
	otherV2 := newTestKey(t, "v2")
	v1 := newTestKey(t, "v1")

	v2Path := writeTestDoc(t, fmt.Sprintf("{\n  \"_public_key\": %q,\n  \"password\": \"synthetic-password\"\n}\n", v2.pub))
	if _, err := EncryptFileInPlace(v2Path); err != nil {
		t.Fatal(err)
	}
	v2Encrypted := string(readTestDoc(t, v2Path))

	v1Path := writeTestDoc(t, fmt.Sprintf("{\n  \"_public_key\": %q,\n  \"password\": \"synthetic-password\"\n}\n", v1.pub))
	if _, err := EncryptFileInPlace(v1Path); err != nil {
		t.Fatal(err)
	}
	v1Encrypted := string(readTestDoc(t, v1Path))

	withFirst := func(doc, field string) string {
		return strings.Replace(doc, "{\n", "{\n  "+field+",\n", 1)
	}

	for _, tc := range []struct {
		name   string
		doc    string
		keydir string
	}{
		{"two_different_v2", withFirst(v2Encrypted, fmt.Sprintf(`"_public_key": %q`, otherV2.pub)), v2.keydir},
		{"two_identical_v2", withFirst(v2Encrypted, fmt.Sprintf(`"_public_key": %q`, v2.pub)), v2.keydir},
		{"escaped_v2", withFirst(v2Encrypted, fmt.Sprintf(`"_public_\u006bey": %q`, otherV2.pub)), v2.keydir},
		{"v1_then_v2", withFirst(v2Encrypted, fmt.Sprintf(`"_public_key": %q`, v1.pub)), v2.keydir},
		{"v2_then_v1", withFirst(v1Encrypted, fmt.Sprintf(`"_public_key": %q`, v2.pub)), v1.keydir},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTestDoc(t, tc.doc)
			assertRefused(t, path, ejsonjson.ErrPublicKeyDuplicate, func() (int, error) {
				return EncryptFileInPlace(path)
			})
			assertRefused(t, path, ejsonjson.ErrPublicKeyDuplicate, func() (int, error) {
				_, err := DecryptFile(path, tc.keydir, "")
				return 0, err
			})
			assertRefused(t, path, ejsonjson.ErrPublicKeyDuplicate, func() (int, error) {
				return ReencryptFileInPlace(path, tc.keydir, "", otherV2.pub)
			})
		})
	}
}

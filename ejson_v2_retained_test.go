package ejson

import (
	"bytes"
	"encoding/base64"
	stdjson "encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/Shopify/ejson/crypto"
	ejsonjson "github.com/Shopify/ejson/json"
)

// v2 encrypt keeps the EJ[2:...] values that are already in a document, and it
// only ever sees the public key. These tests cover the values it must not keep
// because Decrypt is bound to refuse them, and the neighbouring ones it must.

// retainedFixture is a v2 document written in two edit sessions.
type retainedFixture struct {
	key    testKey
	doc    string            // the encrypted document
	stored map[string]string // field name -> EJ[2:...] value
	want   map[string]any    // decrypted fields
}

func newRetainedFixture(t *testing.T) retainedFixture {
	t.Helper()
	key := newTestKey(t, "v2")
	path := writeTestDoc(t, fmt.Sprintf("{\n  \"_public_key\": %q,\n  \"first\": \"synthetic-one\",\n  \"second\": \"synthetic-two\",\n  \"empty\": \"\"\n}\n", key.pub))
	if _, err := EncryptFileInPlace(path); err != nil {
		t.Fatal(err)
	}
	path = writeTestDoc(t, addField(string(readTestDoc(t, path)), `"third": "synthetic-three"`))
	if _, err := EncryptFileInPlace(path); err != nil {
		t.Fatal(err)
	}
	doc := readTestDoc(t, path)
	if sessions, err := ejsonjson.ExtractSessions(doc); err != nil || len(sessions) != 2 {
		t.Fatalf("expected two sessions, got %d (err=%v)", len(sessions), err)
	}

	fx := retainedFixture{key: key, doc: string(doc), stored: map[string]string{}, want: decryptedFields(t, path, key)}
	var fields map[string]any
	if err := stdjson.Unmarshal(doc, &fields); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"first", "second", "empty", "third"} {
		value, _ := fields[name].(string)
		if !strings.HasPrefix(value, "EJ[2:") {
			t.Fatalf("field %q was stored as %q", name, value)
		}
		fx.stored[name] = value
	}
	return fx
}

// addField appends a top-level field to a document written by these tests.
func addField(doc, field string) string {
	return strings.Replace(doc, "\n}\n", ",\n  "+field+"\n}\n", 1)
}

func splitV2Value(t *testing.T, value string) (sid, counter string, ct []byte) {
	t.Helper()
	parts := strings.Split(strings.TrimSuffix(strings.TrimPrefix(value, "EJ[2:"), "]"), ":")
	if len(parts) != 3 {
		t.Fatalf("not a v2 value: %q", value)
	}
	ct, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	return parts[0], parts[1], ct
}

func joinV2Value(sid, counter string, ct []byte) string {
	return "EJ[2:" + sid + ":" + counter + ":" + base64.StdEncoding.EncodeToString(ct) + "]"
}

// assertEncryptRefuses checks that neither entry point writes anything for
// doc, and that the error names the value without quoting any of fx's
// ciphertext or plaintext.
func assertEncryptRefuses(t *testing.T, fx retainedFixture, doc, wantInError string) {
	t.Helper()
	var out bytes.Buffer
	if _, err := Encrypt(strings.NewReader(doc), &out); err == nil || out.Len() != 0 {
		t.Fatalf("Encrypt wrote %d bytes (err=%v), want it to refuse", out.Len(), err)
	}

	path := writeTestDoc(t, doc)
	_, err := EncryptFileInPlace(path)
	if err == nil {
		t.Fatal("expected the input to be refused")
	}
	if after := readTestDoc(t, path); !bytes.Equal(after, []byte(doc)) {
		t.Fatalf("refused input was modified:\n%s", after)
	}
	if !strings.Contains(err.Error(), wantInError) {
		t.Fatalf("got error %q, want one containing %q", err, wantInError)
	}
	for _, value := range fx.stored {
		_, _, ct := splitV2Value(t, value)
		if strings.Contains(err.Error(), base64.StdEncoding.EncodeToString(ct)) {
			t.Fatalf("error quotes a ciphertext: %q", err)
		}
	}
	if strings.Contains(err.Error(), "synthetic") {
		t.Fatalf("error quotes a plaintext: %q", err)
	}
}

// assertEncryptKeeps checks that doc, which has nothing left to encrypt, is
// written back unchanged and still decrypts to want.
func assertEncryptKeeps(t *testing.T, fx retainedFixture, doc string, want map[string]any) {
	t.Helper()
	path := writeTestDoc(t, doc)
	if _, err := EncryptFileInPlace(path); err != nil {
		t.Fatalf("EncryptFileInPlace: %v", err)
	}
	if after := readTestDoc(t, path); !bytes.Equal(after, []byte(doc)) {
		t.Fatalf("encrypt rewrote a fully encrypted file:\n%s", after)
	}
	if got := decryptedFields(t, path, fx.key); !reflect.DeepEqual(got, want) {
		t.Fatalf("fields changed:\ngot:  %#v\nwant: %#v", got, want)
	}
}

func TestV2EncryptRefusesRepeatedSessionCounter(t *testing.T) {
	fx := newRetainedFixture(t)
	first, second, third := fx.stored["first"], fx.stored["second"], fx.stored["third"]
	firstSID, firstCounter, firstCT := splitV2Value(t, first)
	secondSID, secondCounter, _ := splitV2Value(t, second)
	if firstSID != secondSID || firstCounter == secondCounter {
		t.Fatalf("fixture values are not two counters of one session: %s:%s and %s:%s", firstSID, firstCounter, secondSID, secondCounter)
	}
	firstPair := firstSID + ":" + firstCounter
	secondPair := secondSID + ":" + secondCounter

	for name, tc := range map[string]struct{ doc, pair string }{
		"byte_identical_copy":        {addField(fx.doc, `"copy": "`+first+`"`), firstPair},
		"byte_identical_copy_nested": {addField(fx.doc, `"nested": {"list": [1, "`+first+`"]}`), firstPair},
		// Not a copy: the first value now claims the second's session and
		// counter, with its own ciphertext. It comes before the genuine one,
		// so the reader reports the duplicate whichever it visits first.
		"same_counter_different_ciphertext": {strings.Replace(fx.doc, first, joinV2Value(secondSID, secondCounter, firstCT), 1), secondPair},
	} {
		t.Run(name, func(t *testing.T) {
			// The rule being matched: the reader refuses this document.
			err := Decrypt(strings.NewReader(tc.doc), &bytes.Buffer{}, fx.key.keydir, "")
			if err == nil || !strings.Contains(err.Error(), "duplicate v2 nonce") {
				t.Fatalf("fixture is not refused by Decrypt as a duplicate: %v", err)
			}
			want := "duplicate v2 nonce (" + tc.pair + ")"
			assertEncryptRefuses(t, fx, tc.doc, want)
			// Nor when there is something new to encrypt.
			assertEncryptRefuses(t, fx, addField(tc.doc, `"added": "synthetic-added"`), want)
		})
	}

	t.Run("same_counter_in_another_session_is_kept", func(t *testing.T) {
		// The only value of the second session has counter 0, and so does one
		// value of the first.
		thirdSID, thirdCounter, _ := splitV2Value(t, third)
		var shared int
		for _, value := range fx.stored {
			if valueSID, valueCounter, _ := splitV2Value(t, value); valueCounter == thirdCounter && valueSID != thirdSID {
				shared++
			}
		}
		if shared != 1 {
			t.Fatalf("fixture has %d values sharing counter %s with another session, want 1", shared, thirdCounter)
		}
		assertEncryptKeeps(t, fx, fx.doc, fx.want)
	})

	t.Run("copy_the_reader_does_not_visit_is_kept", func(t *testing.T) {
		// An underscore field is never decrypted, so it is not a second use.
		assertEncryptKeeps(t, fx, addField(fx.doc, `"_backup": "`+first+`"`), mergeFields(fx.want, "_backup", first))
	})

	t.Run("incremental_write_is_accepted", func(t *testing.T) {
		path := writeTestDoc(t, addField(fx.doc, `"added": "synthetic-added"`))
		if _, err := EncryptFileInPlace(path); err != nil {
			t.Fatalf("EncryptFileInPlace: %v", err)
		}
		out := readTestDoc(t, path)
		for name, value := range fx.stored {
			if !bytes.Contains(out, []byte(`"`+name+`": "`+value+`"`)) {
				t.Fatalf("existing value %q was rewritten:\n%s", name, out)
			}
		}
		if sessions, err := ejsonjson.ExtractSessions(out); err != nil || len(sessions) != 3 {
			t.Fatalf("expected three sessions, got %d (err=%v)", len(sessions), err)
		}
		if got, want := decryptedFields(t, path, fx.key), mergeFields(fx.want, "added", "synthetic-added"); !reflect.DeepEqual(got, want) {
			t.Fatalf("fields changed:\ngot:  %#v\nwant: %#v", got, want)
		}
	})
}

func TestV2EncryptRefusesCiphertextShorterThanTag(t *testing.T) {
	const tagSize = 16 // AES-GCM
	fx := newRetainedFixture(t)
	first := fx.stored["first"]
	sid, counter, ct := splitV2Value(t, first)
	if len(ct) <= tagSize {
		t.Fatalf("fixture ciphertext is only %d bytes", len(ct))
	}

	for name, short := range map[string]string{
		"one_byte":           joinV2Value(sid, counter, ct[:1]),
		"one_short_of_a_tag": joinV2Value(sid, counter, ct[:tagSize-1]),
	} {
		t.Run(name, func(t *testing.T) {
			doc := strings.Replace(fx.doc, first, short, 1)
			// The reader cannot open this document.
			err := Decrypt(strings.NewReader(doc), &bytes.Buffer{}, fx.key.keydir, "")
			if !errors.Is(err, crypto.ErrDecryptionFailed) {
				t.Fatalf("fixture is not refused by Decrypt as undecryptable: %v", err)
			}
			want := "truncated v2 value (" + sid + ":" + counter + ")"
			assertEncryptRefuses(t, fx, doc, want)
			// Nor when there is something new to encrypt.
			assertEncryptRefuses(t, fx, addField(doc, `"added": "synthetic-added"`), want)
		})

		// v1 encrypt is unchanged: it refuses anything shaped like a v2 value,
		// as it did before, without looking at the ciphertext.
		t.Run(name+"_in_a_v1_document", func(t *testing.T) {
			v1 := newTestKey(t, "v1")
			path := writeTestDoc(t, fmt.Sprintf("{\n  \"_public_key\": %q,\n  \"value\": %q\n}\n", v1.pub, short))
			before := readTestDoc(t, path)
			_, err := EncryptFileInPlace(path)
			if err == nil || !strings.Contains(err.Error(), "v1 document cannot contain EJ[2:...] values") {
				t.Fatalf("got error %v, want the v1 refusal of a v2 value", err)
			}
			if after := readTestDoc(t, path); !bytes.Equal(after, before) {
				t.Fatalf("refused input was modified:\n%s", after)
			}
		})
	}

	t.Run("exact_tag_length_is_kept", func(t *testing.T) {
		// An encrypted empty string is nothing but its tag.
		if _, _, emptyCT := splitV2Value(t, fx.stored["empty"]); len(emptyCT) != tagSize {
			t.Fatalf("empty string was stored as %d bytes, want %d", len(emptyCT), tagSize)
		}
		if fx.want["empty"] != "" {
			t.Fatalf("fixture does not hold an empty string: %#v", fx.want)
		}
		assertEncryptKeeps(t, fx, fx.doc, fx.want)
	})
}

// Rotation knows every value is plaintext, so it seals them all. That holds
// for a literal shaped like a v2 value that encrypt would refuse to keep, and
// for the same literal twice.
func TestReencryptSealsPlaintextShapedLikeRefusedV2Values(t *testing.T) {
	const literal = "EJ[2:0123456789abcdef0123456789abcdef:0:c3ludGhldGlj]" // 9-byte ciphertext field
	source := newTestKey(t, "v1")
	path := writeTestDoc(t, fmt.Sprintf("{\n  \"_public_key\": %q,\n  \"one\": %q,\n  \"two\": %q\n}\n",
		source.pub, sealV1(t, source.pub, literal), sealV1(t, source.pub, literal)))
	want := map[string]any{"one": literal, "two": literal}
	if got := decryptedFields(t, path, source); !reflect.DeepEqual(got, want) {
		t.Fatalf("fixture does not hold the literals: %#v", got)
	}

	// v1 -> v2, then v2 -> v2.
	for _, step := range []string{"migrate", "rotate"} {
		target := newTestKey(t, "v2")
		if _, err := ReencryptFileInPlace(path, source.keydir, "", target.pub); err != nil {
			t.Fatalf("%s: ReencryptFileInPlace: %v", step, err)
		}
		if out := string(readTestDoc(t, path)); strings.Contains(out, literal) {
			t.Fatalf("%s: decrypted literal was written without being sealed:\n%s", step, out)
		}
		if got := decryptedFields(t, path, target); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: fields changed:\ngot:  %#v\nwant: %#v", step, got, want)
		}
		source = target
	}
}

func mergeFields(fields map[string]any, name string, value any) map[string]any {
	merged := map[string]any{name: value}
	for k, v := range fields {
		merged[k] = v
	}
	return merged
}

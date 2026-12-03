package ejson

import (
	"bytes"
	"encoding/base64"
	stdjson "encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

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

func TestV2RetainedValues(t *testing.T) {
	key := newTestKey(t, "v2")
	path := writeTestDoc(t, fmt.Sprintf(`{"_public_key":%q,"empty":""}`, key.pub))
	if _, err := EncryptFileInPlace(path); err != nil {
		t.Fatal(err)
	}
	doc := string(readTestDoc(t, path))
	var fields map[string]string
	if err := stdjson.Unmarshal([]byte(doc), &fields); err != nil {
		t.Fatal(err)
	}
	empty := fields["empty"]
	sid, counter, ct := splitV2Value(t, empty)
	if len(ct) != 16 {
		t.Fatalf("empty ciphertext: got %d bytes, want only the GCM tag", len(ct))
	}
	withField := func(field string) string {
		return strings.TrimSuffix(doc, "}") + "," + field + "}"
	}

	t.Run("exact_tag_and_skipped_copy", func(t *testing.T) {
		doc := withField(fmt.Sprintf(`"_backup":%q`, empty))
		path := writeTestDoc(t, doc)
		if _, err := EncryptFileInPlace(path); err != nil {
			t.Fatal(err)
		}
		if string(readTestDoc(t, path)) != doc {
			t.Fatal("fully encrypted document changed")
		}
		if got := decryptedFields(t, path, key); got["empty"] != "" || got["_backup"] != empty {
			t.Fatalf("unexpected decrypted fields: %#v", got)
		}
	})

	pair := "(" + sid + ":" + counter + ")"
	short := joinV2Value(sid, counter, ct[:15])
	shortCT := base64.StdEncoding.EncodeToString(ct[:15])
	// A different ciphertext with the same nonce is still a duplicate.
	ct[0] ^= 1
	mixed := withField(fmt.Sprintf(`"added":"added-secret","nested":{"list":[%q]}`, joinV2Value(sid, counter, ct)))
	for _, tc := range []struct{ name, doc, want string }{
		{"nested_duplicate", mixed, "duplicate v2 nonce " + pair},
		{"short_tag", strings.Replace(doc, empty, short, 1), "truncated v2 value " + pair},
		{"short_v2_value_in_v1", fmt.Sprintf(`{"_public_key":%q,"value":%q}`, newTestKey(t, "v1").pub, short), "v1 document cannot contain EJ[2:...] values"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTestDoc(t, tc.doc)
			_, err := EncryptFileInPlace(path)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got error %v, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), shortCT) || strings.Contains(err.Error(), base64.StdEncoding.EncodeToString(ct)) || strings.Contains(err.Error(), "added-secret") {
				t.Fatal("refusal disclosed value contents")
			}
			if string(readTestDoc(t, path)) != tc.doc {
				t.Fatal("refused file changed")
			}
		})
	}

	var out bytes.Buffer
	if _, err := Encrypt(strings.NewReader(mixed), &out); err == nil || out.Len() != 0 {
		t.Fatalf("Encrypt wrote %d bytes (err=%v), want refusal without output", out.Len(), err)
	}
}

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

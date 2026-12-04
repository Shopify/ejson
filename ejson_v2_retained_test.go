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

// Pruning must keep any v2 session referenced by an EJ[2:...] value under an
// underscore-prefixed key (which Walker skips), both on no-op encrypt and when
// adding new plaintext values.
func TestV2EncryptPruningPreservesSkippedSessionReferences(t *testing.T) {
	key := newTestKey(t, "v2")

	t.Run("rename_to_underscore_and_back", func(t *testing.T) {
		path := writeTestDoc(t, fmt.Sprintf("{\n  \"_public_key\": %q,\n  \"a\": \"synthetic-secret\"\n}\n", key.pub))
		if _, err := EncryptFileInPlace(path); err != nil {
			t.Fatal(err)
		}
		encrypted := string(readTestDoc(t, path))
		renamed := strings.Replace(encrypted, `"a":`, `"_a":`, 1)
		path = writeTestDoc(t, renamed)

		if _, err := EncryptFileInPlace(path); err != nil {
			t.Fatalf("EncryptFileInPlace after rename to _a: %v", err)
		}
		if after := string(readTestDoc(t, path)); after != renamed {
			t.Fatalf("session referenced by _a was pruned or modified:\n%s", after)
		}

		// Renaming _a back to a must still encrypt and decrypt cleanly.
		restored := strings.Replace(string(readTestDoc(t, path)), `"_a":`, `"a":`, 1)
		path = writeTestDoc(t, restored)
		if _, err := EncryptFileInPlace(path); err != nil {
			t.Fatalf("EncryptFileInPlace after rename back to a: %v", err)
		}
		if got := decryptedFields(t, path, key); got["a"] != "synthetic-secret" {
			t.Fatalf("decrypted fields: got %#v, want a=synthetic-secret", got)
		}
	})

	t.Run("backup_with_new_plaintext_and_stale_session", func(t *testing.T) {
		// Session 1 seals "backup"; session 2 seals "stale".
		path := writeTestDoc(t, fmt.Sprintf("{\n  \"_public_key\": %q,\n  \"backup\": \"synthetic-backup\"\n}\n", key.pub))
		if _, err := EncryptFileInPlace(path); err != nil {
			t.Fatal(err)
		}
		afterS1 := string(readTestDoc(t, path))
		withStale := strings.Replace(afterS1, "\n}\n", ",\n  \"stale\": \"synthetic-stale\"\n}\n", 1)
		path = writeTestDoc(t, withStale)
		if _, err := EncryptFileInPlace(path); err != nil {
			t.Fatal(err)
		}
		twoSessions := string(readTestDoc(t, path))
		var m1, m2 map[string]string
		if err := stdjson.Unmarshal([]byte(afterS1), &m1); err != nil {
			t.Fatal(err)
		}
		if err := stdjson.Unmarshal([]byte(twoSessions), &m2); err != nil {
			t.Fatal(err)
		}
		backupSID, _, _ := splitV2Value(t, m1["backup"])
		staleSID, _, _ := splitV2Value(t, m2["stale"])

		// Move "backup" under "_backup", drop "stale", and add a new plaintext field.
		edited := strings.Replace(twoSessions, `"backup":`, `"_backup":`, 1)
		edited = strings.Replace(edited, fmt.Sprintf(",\n  \"stale\": %q", m2["stale"]), ",\n  \"added\": \"synthetic-added\"", 1)
		path = writeTestDoc(t, edited)
		if _, err := EncryptFileInPlace(path); err != nil {
			t.Fatalf("EncryptFileInPlace: %v", err)
		}
		out := string(readTestDoc(t, path))
		if !strings.Contains(out, "_ejson_v2_session_"+backupSID) {
			t.Fatalf("session %s referenced by _backup was pruned:\n%s", backupSID, out)
		}
		if strings.Contains(out, "_ejson_v2_session_"+staleSID) {
			t.Fatalf("unreferenced session %s was not pruned:\n%s", staleSID, out)
		}
		if got := decryptedFields(t, path, key); got["added"] != "synthetic-added" || got["_backup"] != m1["backup"] {
			t.Fatalf("unexpected decrypted fields: %#v", got)
		}

		// Promoting _backup back to backup decrypts both secrets.
		promoted := strings.Replace(out, `"_backup":`, `"backup":`, 1)
		path = writeTestDoc(t, promoted)
		if got := decryptedFields(t, path, key); got["backup"] != "synthetic-backup" || got["added"] != "synthetic-added" {
			t.Fatalf("promoted backup did not decrypt cleanly: %#v", got)
		}
	})

	t.Run("nested_and_array_skipped_values", func(t *testing.T) {
		path := writeTestDoc(t, fmt.Sprintf("{\n  \"_public_key\": %q,\n  \"one\": \"secret-one\",\n  \"two\": \"secret-two\"\n}\n", key.pub))
		if _, err := EncryptFileInPlace(path); err != nil {
			t.Fatal(err)
		}
		enc := string(readTestDoc(t, path))
		var fields map[string]string
		if err := stdjson.Unmarshal([]byte(enc), &fields); err != nil {
			t.Fatal(err)
		}
		sid, _, _ := splitV2Value(t, fields["one"])
		sessField := "_ejson_v2_session_" + sid

		for _, tc := range []struct {
			name string
			doc  string
		}{
			{
				"nested_object",
				fmt.Sprintf("{\n  \"_public_key\": %q,\n  %q: %q,\n  \"nested\": {\n    \"_backup\": %q\n  },\n  \"fresh\": \"plain\"\n}\n",
					key.pub, sessField, fields[sessField], fields["one"]),
			},
			{
				"skipped_array",
				fmt.Sprintf("{\n  \"_public_key\": %q,\n  %q: %q,\n  \"_backups\": [%q],\n  \"fresh\": \"plain\"\n}\n",
					key.pub, sessField, fields[sessField], fields["two"]),
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				p := writeTestDoc(t, tc.doc)
				if _, err := EncryptFileInPlace(p); err != nil {
					t.Fatalf("EncryptFileInPlace: %v", err)
				}
				if out := string(readTestDoc(t, p)); !strings.Contains(out, sessField) {
					t.Fatalf("session %s was pruned despite skipped reference:\n%s", sid, out)
				}
			})
		}
	})
}

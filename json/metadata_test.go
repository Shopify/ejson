package json

import (
	stdjson "encoding/json"
	"reflect"
	"strings"
	"testing"

	ejsoncrypto "github.com/Shopify/ejson/crypto"
)

func TestExtractV2PublicKeyAndSessions(t *testing.T) {
	pub, _, err := ejsoncrypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	sess, _, err := ejsoncrypto.NewHybridSession(pub)
	if err != nil {
		t.Fatal(err)
	}

	doc := []byte(`{
  "_public_key": "` + pub.String() + `",
  "` + sess.FieldName() + `": "` + sess.EncBase64() + `",
  "secret": "plain"
}`)

	gotPub, err := ExtractCryptoPublicKey(doc)
	if err != nil {
		t.Fatalf("ExtractCryptoPublicKey: %v", err)
	}
	if gotPub.Version() != ejsoncrypto.SchemaVersionHybrid || gotPub.KeyID() != pub.KeyID() {
		t.Fatalf("got version=%d keyID=%q", gotPub.Version(), gotPub.KeyID())
	}

	gotSessions, err := ExtractSessions(doc)
	if err != nil || len(gotSessions) != 1 || gotSessions[0].ID != sess.ID {
		t.Fatalf("ExtractSessions: sessions=%v err=%v", gotSessions, err)
	}

	// Legacy v1 ExtractPublicKey must fail closed on a v2 key.
	if _, err := ExtractPublicKey(doc); err != ErrPublicKeyInvalid {
		t.Fatalf("ExtractPublicKey on v2 doc: got %v, want ErrPublicKeyInvalid", err)
	}
}

func TestFormatPreservingSessionMetadataEdits(t *testing.T) {
	cases := []struct {
		name string
		in   string
	}{
		{
			name: "compact_single_line",
			in:   `{"_public_key":"v2:abc","secret":"val"}`,
		},
		{
			name: "spaced_single_line",
			in:   `{"_public_key": "v2:abc", "secret": "val"}`,
		},
		{
			name: "only_public_key_single_line",
			in:   `{"_public_key": "v2:abc"}`,
		},
		{
			name: "pretty_2_space",
			in:   "{\n  \"_public_key\": \"v2:abc\",\n  \"nested\": {\n    \"k\": \"v\"\n  },\n  \"secret\": \"val\"\n}\n",
		},
		{
			name: "pretty_4_space_crlf",
			in:   "{\r\n    \"_public_key\": \"v2:abc\",\r\n    \"secret\": \"val\"\r\n}\r\n",
		},
		{
			name: "pretty_tab_public_key_last",
			in:   "{\n\t\"secret\": \"val\",\n\t\"_public_key\": \"v2:abc\"\n}\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Insert first session field after _public_key.
			out, err := InsertSession([]byte(tc.in), ejsoncrypto.Session{ID: "aaaa", Enc: []byte("one")})
			if err != nil {
				t.Fatalf("insert session 1: %v", err)
			}
			assertValidJSON(t, out)

			// Insert second session field after the first session field.
			out, err = InsertSession(out, ejsoncrypto.Session{ID: "bbbb", Enc: []byte("two")})
			if err != nil {
				t.Fatalf("insert session 2: %v", err)
			}
			assertValidJSON(t, out)

			// Prune only session aaaa, keeping bbbb.
			out, err = DeleteTopLevelFieldsByPrefix(out, ejsoncrypto.SessionFieldPrefix, func(name string) bool {
				return name == ejsoncrypto.SessionFieldPrefix+"bbbb"
			})
			if err != nil {
				t.Fatalf("prune session aaaa: %v", err)
			}
			assertValidJSON(t, out)
			if strings.Contains(string(out), "aaaa") || !strings.Contains(string(out), "bbbb") {
				t.Fatalf("unexpected session prune result:\n%s", out)
			}

			// Update _public_key in place.
			out, err = ReplacePublicKey(out, "v2:replaced")
			if err != nil {
				t.Fatalf("ReplacePublicKey: %v", err)
			}
			assertValidJSON(t, out)
			var parsed map[string]any
			if err := stdjson.Unmarshal(out, &parsed); err != nil {
				t.Fatal(err)
			}
			if parsed[PublicKeyField] != "v2:replaced" || parsed[ejsoncrypto.SessionFieldPrefix+"bbbb"] != "dHdv" {
				t.Fatalf("unexpected parsed map: %#v", parsed)
			}
		})
	}
}

func TestInsertSessionAfterLastDecodedSession(t *testing.T) {
	const prefix = `{"_public_key":"k","_ejson_v2_session_a":"x","\u005fejson_v2_session_a":"x"`
	const rest = `,"secret":"s"}`
	out, err := InsertSession([]byte(prefix+rest), ejsoncrypto.Session{ID: "b", Enc: []byte("two")})
	if want := prefix + `,"_ejson_v2_session_b":"dHdv"` + rest; err != nil || string(out) != want {
		t.Fatalf("InsertSession: got %s, %v; want %s", out, err, want)
	}
}

func TestMetadataEditPreconditions(t *testing.T) {
	for doc, want := range map[string]error{
		`{"other":1}`: ErrPublicKeyMissing,
		`{"_public_key":"a","\u005fpublic_key":"b"}`: ErrPublicKeyDuplicate,
	} {
		if _, err := ReplacePublicKey([]byte(doc), "new"); err != want {
			t.Fatalf("ReplacePublicKey(%s): got %v, want %v", doc, err, want)
		}
	}
	session := ejsoncrypto.Session{ID: "aaaa"}
	for _, doc := range []string{`{"other":1}`, `{"_public_key":"a","\u005fejson_v2_session_aaaa":"enc"}`} {
		if _, err := InsertSession([]byte(doc), session); err == nil {
			t.Fatalf("InsertSession(%s) unexpectedly succeeded", doc)
		}
	}
}

func TestSkippedHybridSessionRefs(t *testing.T) {
	const (
		sid1 = "0123456789abcdef0123456789abcdef"
		sid2 = "fedcba9876543210fedcba9876543210"
		sid3 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		sid4 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		sid5 = "cccccccccccccccccccccccccccccccc"
	)
	val := func(sid string) string {
		return "EJ[2:" + sid + ":0:AAAA]"
	}
	doc := `{
  "_public_key": "v2:abc",
  "_backup": "` + val(sid1) + `",
  "nested": {"_inner": "` + val(sid2) + `", "active": "` + val(sid5) + `"},
  "_backups": ["plain", "` + val(sid3) + `"],
  "_wrapper": {"active": "` + val(sid5) + `", "_deep": "` + val(sid4) + `"},
  "_escaped_val": "\u0045J[2:` + sid1 + `:1:AAAA]",
  "_non_canonical": "EJ[02:` + sid5 + `:0:AAAA]",
  "\u005fnot_skipped": "` + val(sid5) + `"
}`
	got, err := SkippedHybridSessionRefs([]byte(doc))
	if err != nil {
		t.Fatalf("SkippedHybridSessionRefs: %v", err)
	}
	want := []SkippedSessionRef{
		{Path: "_backup", SessionID: sid1},
		{Path: "nested._inner", SessionID: sid2},
		{Path: "_backups", SessionID: sid3},
		{Path: "_wrapper._deep", SessionID: sid4},
		{Path: "_escaped_val", SessionID: sid1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("SkippedHybridSessionRefs:\ngot:  %#v\nwant: %#v", got, want)
	}
}

func assertValidJSON(t *testing.T, data []byte) {
	t.Helper()
	if !stdjson.Valid(data) {
		t.Fatalf("invalid JSON produced:\n%s", data)
	}
}

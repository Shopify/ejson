package json

import (
	stdjson "encoding/json"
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
			out, err := InsertTopLevelStringAfterPrefix([]byte(tc.in), ejsoncrypto.SessionFieldPrefix, PublicKeyField, ejsoncrypto.SessionFieldPrefix+"aaaa", "ENC1")
			if err != nil {
				t.Fatalf("insert session 1: %v", err)
			}
			assertValidJSON(t, out)

			// Insert second session field after the first session field.
			out, err = InsertTopLevelStringAfterPrefix(out, ejsoncrypto.SessionFieldPrefix, PublicKeyField, ejsoncrypto.SessionFieldPrefix+"bbbb", "ENC2")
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
			out, err = SetTopLevelStringField(out, "", PublicKeyField, "v2:replaced")
			if err != nil {
				t.Fatalf("SetTopLevelStringField: %v", err)
			}
			assertValidJSON(t, out)
			var parsed map[string]any
			if err := stdjson.Unmarshal(out, &parsed); err != nil {
				t.Fatal(err)
			}
			if parsed[PublicKeyField] != "v2:replaced" || parsed[ejsoncrypto.SessionFieldPrefix+"bbbb"] != "ENC2" {
				t.Fatalf("unexpected parsed map: %#v", parsed)
			}
		})
	}
}

func assertValidJSON(t *testing.T, data []byte) {
	t.Helper()
	if !stdjson.Valid(data) {
		t.Fatalf("invalid JSON produced:\n%s", data)
	}
}

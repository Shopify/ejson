package json

import (
	"encoding/base64"
	stdjson "encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	ejsoncrypto "github.com/Shopify/ejson/crypto"
	"pgregory.net/rapid"
)

func genSafeAppKey() *rapid.Generator[string] {
	return rapid.OneOf(
		rapid.StringMatching(`[a-z][a-z0-9_]{0,8}`),
		rapid.StringMatching(`_[a-d][a-z0-9]{0,6}`), // underscore key never colliding with _public_key or _ejson_v2_session_
	)
}

func genSimpleJSONValue() *rapid.Generator[any] {
	return rapid.OneOf(
		rapid.Map(rapid.StringN(0, 20, 20), func(s string) any { return s }),
		rapid.Map(rapid.IntRange(-1000, 1000), func(n int) any { return float64(n) }),
		rapid.Map(rapid.Bool(), func(b bool) any { return b }),
		rapid.Just[any](nil),
		rapid.Just[any](map[string]any{}),
		rapid.Just[any]([]any{}),
		rapid.Map(rapid.StringN(0, 8, 8), func(s string) any { return map[string]any{"k": s} }),
		rapid.Map(rapid.StringN(0, 8, 8), func(s string) any { return []any{s, float64(1)} }),
	)
}

func renderDocWithStyle(t *rapid.T, style string, order []string, fields map[string]any) []byte {
	var open, close, sep, comma string
	switch style {
	case "compact":
		open, close, sep, comma = "{", "}", ":", ","
	case "spaced":
		open, close, sep, comma = "{", "}", ": ", ", "
	case "pretty2":
		open, close, sep, comma = "{\n  ", "\n}\n", ": ", ",\n  "
	case "pretty4_crlf":
		open, close, sep, comma = "{\r\n    ", "\r\n}\r\n", ": ", ",\r\n    "
	case "pretty_tab":
		open, close, sep, comma = "{\n\t", "\n}\n", ": ", ",\n\t"
	case "weird_colon":
		open, close, sep, comma = "{ ", " }\n", " :\n  ", " , "
	default:
		t.Fatalf("unknown style %q", style)
	}
	var b strings.Builder
	b.WriteString(open)
	for i, k := range order {
		if i > 0 {
			b.WriteString(comma)
		}
		kb, err := stdjson.Marshal(k)
		if err != nil {
			t.Fatal(err)
		}
		vb, err := stdjson.Marshal(fields[k])
		if err != nil {
			t.Fatal(err)
		}
		b.Write(kb)
		b.WriteString(sep)
		b.Write(vb)
	}
	b.WriteString(close)
	return []byte(b.String())
}

func TestPropFormatPreservingMetadataEdits(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		style := rapid.SampledFrom([]string{"compact", "spaced", "pretty2", "pretty4_crlf", "pretty_tab", "weird_colon"}).Draw(t, "style")
		appKeys := rapid.SliceOfNDistinct(genSafeAppKey(), 0, 6, rapid.ID[string]).Draw(t, "appKeys")

		model := make(map[string]any, len(appKeys)+4)
		order := make([]string, 0, len(appKeys)+1)
		pkPos := rapid.IntRange(0, len(appKeys)).Draw(t, "pkPos")
		for i, k := range appKeys {
			if i == pkPos {
				order = append(order, PublicKeyField)
			}
			order = append(order, k)
			model[k] = genSimpleJSONValue().Draw(t, "val_"+k)
		}
		if pkPos == len(appKeys) {
			order = append(order, PublicKeyField)
		}
		model[PublicKeyField] = "v2:initial"

		doc := renderDocWithStyle(t, style, order, model)
		if !stdjson.Valid(doc) {
			t.Fatalf("initial doc invalid JSON: %s", doc)
		}

		var sessionIDs []string
		ops := rapid.IntRange(1, 8).Draw(t, "ops")
		for opIdx := range ops {
			action := rapid.SampledFrom([]string{"insert", "delete_one", "prune", "replace_pk"}).Draw(t, fmt.Sprintf("op_%d", opIdx))
			var err error
			switch action {
			case "insert":
				sid := rapid.StringMatching(`[0-9a-f]{8}`).Draw(t, "sid")
				if _, exists := model[ejsoncrypto.SessionFieldPrefix+sid]; exists {
					continue
				}
				enc := rapid.SliceOfN(rapid.Byte(), 1, 24).Draw(t, "enc")
				sess := ejsoncrypto.Session{ID: sid, Enc: enc}
				doc, err = InsertSession(doc, sess)
				if err != nil {
					t.Fatalf("InsertSession(%s): %v\ndoc:\n%s", sid, err, doc)
				}
				model[sess.FieldName()] = sess.EncBase64()
				sessionIDs = append(sessionIDs, sid)

			case "delete_one":
				if len(sessionIDs) == 0 {
					continue
				}
				idx := rapid.IntRange(0, len(sessionIDs)-1).Draw(t, "delIdx")
				field := ejsoncrypto.SessionFieldPrefix + sessionIDs[idx]
				doc, err = DeleteTopLevelField(doc, field)
				if err != nil {
					t.Fatalf("DeleteTopLevelField(%s): %v", field, err)
				}
				delete(model, field)
				sessionIDs = append(sessionIDs[:idx], sessionIDs[idx+1:]...)

			case "prune":
				keep := make(map[string]bool, len(sessionIDs))
				var remaining []string
				for _, sid := range sessionIDs {
					if rapid.Bool().Draw(t, "keep_"+sid) {
						keep[ejsoncrypto.SessionFieldPrefix+sid] = true
						remaining = append(remaining, sid)
					} else {
						delete(model, ejsoncrypto.SessionFieldPrefix+sid)
					}
				}
				doc, err = DeleteTopLevelFieldsByPrefix(doc, ejsoncrypto.SessionFieldPrefix, func(name string) bool {
					return keep[name]
				})
				if err != nil {
					t.Fatalf("DeleteTopLevelFieldsByPrefix: %v", err)
				}
				sessionIDs = remaining

			case "replace_pk":
				newPK := "v2:" + rapid.StringMatching(`[A-Za-z0-9+/]{8,24}`).Draw(t, "newPK")
				doc, err = ReplacePublicKey(doc, newPK)
				if err != nil {
					t.Fatalf("ReplacePublicKey: %v", err)
				}
				model[PublicKeyField] = newPK
			}

			if !stdjson.Valid(doc) {
				t.Fatalf("invalid JSON after %s:\n%s", action, doc)
			}
			var got map[string]any
			if err := stdjson.Unmarshal(doc, &got); err != nil {
				t.Fatalf("unmarshal failed after %s: %v\n%s", action, err, doc)
			}
			if !reflect.DeepEqual(got, model) {
				t.Fatalf("model mismatch after %s:\ngot:  %#v\nwant: %#v\ndoc:\n%s", action, got, model, doc)
			}
		}
	})
}

// TestPropWalkerAndSkippedRefsPartitionAllHybridValues verifies that for
// arbitrary nested JSON documents (with objects, arrays, raw _-prefixed keys,
// escaped \u005f keys, and mixed values), Walker and SkippedHybridSessionRefs
// partition every structurally valid EJ[2:...] value with zero misses and zero
// overlap.
func TestPropWalkerAndSkippedRefsPartitionAllHybridValues(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		activeExpected := make(map[string]int)
		var skippedExpected []SkippedSessionRef
		counter := 0

		var genNode func(depth int, isComment bool, path []string) string
		genNode = func(depth int, isComment bool, path []string) string {
			maxKind := 5
			if depth >= 3 {
				maxKind = 3
			}
			kind := rapid.IntRange(0, maxKind).Draw(t, "kind")
			switch kind {
			case 0: // valid EJ[2:...] string
				sid := rapid.StringMatching(`[0-9a-f]{32}`).Draw(t, "sid")
				n := counter
				counter++
				ct := base64.StdEncoding.EncodeToString([]byte{byte(n), 1, 2, 3})
				v := fmt.Sprintf("EJ[2:%s:%d:%s]", sid, n, ct)
				if isComment {
					skippedExpected = append(skippedExpected, SkippedSessionRef{
						Path:      strings.Join(path, "."),
						SessionID: sid,
					})
				} else {
					activeExpected[sid]++
				}
				if rapid.Bool().Draw(t, "escapeE") {
					return `"\u0045` + v[1:] + `"`
				}
				b, _ := stdjson.Marshal(v)
				return string(b)

			case 1: // non-canonical EJ[02:...] or plain string (never counted)
				if rapid.Bool().Draw(t, "nonCanonical") {
					sid := rapid.StringMatching(`[0-9a-f]{32}`).Draw(t, "badSid")
					return fmt.Sprintf(`"EJ[02:%s:0:AAAA]"`, sid)
				}
				b, _ := stdjson.Marshal(rapid.StringN(0, 12, 12).Draw(t, "plain"))
				return string(b)

			case 2: // number
				return fmt.Sprintf("%d", rapid.IntRange(-99, 99).Draw(t, "num"))

			case 3: // bool / null
				return rapid.SampledFrom([]string{"true", "false", "null"}).Draw(t, "lit")

			case 4: // array: inherits enclosing isComment state and path
				n := rapid.IntRange(0, 3).Draw(t, "arrLen")
				elems := make([]string, n)
				for i := range n {
					elems[i] = genNode(depth+1, isComment, path)
				}
				return "[" + strings.Join(elems, ", ") + "]"

			default: // object: resets isComment for its own keys
				n := rapid.IntRange(0, 3).Draw(t, "objLen")
				parts := make([]string, n)
				for i := range n {
					keyKind := rapid.IntRange(0, 2).Draw(t, "keyKind")
					var rawKey, decodedKey string
					var childComment bool
					switch keyKind {
					case 0:
						decodedKey = fmt.Sprintf("k%d", i)
						rawKey = fmt.Sprintf(`"%s"`, decodedKey)
						childComment = false
					case 1:
						decodedKey = fmt.Sprintf("_k%d", i)
						rawKey = fmt.Sprintf(`"%s"`, decodedKey)
						childComment = true
					default:
						decodedKey = fmt.Sprintf("_k%d", i)
						rawKey = fmt.Sprintf(`"\u005fk%d"`, i)
						childComment = false
					}
					childPath := append(append([]string(nil), path...), decodedKey)
					parts[i] = rawKey + ": " + genNode(depth+1, childComment, childPath)
				}
				return "{" + strings.Join(parts, ", ") + "}"
			}
		}

		n := rapid.IntRange(1, 5).Draw(t, "topLen")
		parts := make([]string, n)
		for i := range n {
			keyKind := rapid.IntRange(0, 2).Draw(t, "topKeyKind")
			var rawKey, decodedKey string
			var childComment bool
			switch keyKind {
			case 0:
				decodedKey = fmt.Sprintf("top%d", i)
				rawKey = fmt.Sprintf(`"%s"`, decodedKey)
				childComment = false
			case 1:
				decodedKey = fmt.Sprintf("_top%d", i)
				rawKey = fmt.Sprintf(`"%s"`, decodedKey)
				childComment = true
			default:
				decodedKey = fmt.Sprintf("_top%d", i)
				rawKey = fmt.Sprintf(`"\u005ftop%d"`, i)
				childComment = false
			}
			parts[i] = rawKey + ": " + genNode(1, childComment, []string{decodedKey})
		}
		doc := []byte("{\n  " + strings.Join(parts, ",\n  ") + "\n}\n")
		if !stdjson.Valid(doc) {
			t.Fatalf("generated invalid JSON:\n%s", doc)
		}

		var mu sync.Mutex
		walkerGot := make(map[string]int)
		w := Walker{Action: func(b []byte) ([]byte, error) {
			if sid, ok := ejsoncrypto.HybridBoxedSessionID(b); ok {
				mu.Lock()
				walkerGot[sid]++
				mu.Unlock()
			}
			return b, nil
		}}
		if _, err := w.Walk(doc); err != nil {
			t.Fatalf("Walk failed: %v\ndoc:\n%s", err, doc)
		}

		refs, err := SkippedHybridSessionRefs(doc)
		if err != nil {
			t.Fatalf("SkippedHybridSessionRefs failed: %v\ndoc:\n%s", err, doc)
		}

		if !reflect.DeepEqual(walkerGot, activeExpected) {
			t.Fatalf("Walker active hybrid refs mismatch:\ngot:  %v\nwant: %v\ndoc:\n%s", walkerGot, activeExpected, doc)
		}
		if !reflect.DeepEqual(refs, skippedExpected) {
			t.Fatalf("SkippedHybridSessionRefs mismatch:\ngot:  %#v\nwant: %#v\ndoc:\n%s", refs, skippedExpected, doc)
		}
	})
}

func TestPropExtractPublicKeyAndSessionsFailClosed(t *testing.T) {
	t.Parallel()
	v2Pub, _, err := ejsoncrypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	v2Pub2, _, err := ejsoncrypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	sess1, _, err := ejsoncrypto.NewHybridSession(v2Pub)
	if err != nil {
		t.Fatal(err)
	}
	sess2, _, err := ejsoncrypto.NewHybridSession(v2Pub)
	if err != nil {
		t.Fatal(err)
	}
	v1Pub1 := strings.Repeat("a", 64)
	v1Pub2 := strings.Repeat("b", 64)

	pkSpellings := []string{`"_public_key"`, `"\u005fpublic_key"`, `"_public_\u006bey"`}

	rapid.Check(t, func(t *rapid.T) {
		// 1. Any duplicate _public_key involving a v2 key fails closed with ErrPublicKeyDuplicate.
		k1 := rapid.SampledFrom(pkSpellings).Draw(t, "k1")
		k2 := rapid.SampledFrom(pkSpellings).Draw(t, "k2")
		v1 := rapid.SampledFrom([]string{v2Pub.String(), v2Pub2.String(), v1Pub1, "not-a-key"}).Draw(t, "v1")
		v2 := rapid.SampledFrom([]string{v2Pub.String(), v2Pub2.String(), v1Pub2, "not-a-key"}).Draw(t, "v2")
		doc := []byte(fmt.Sprintf(`{%s:%q,%s:%q,"secret":"x"}`, k1, v1, k2, v2))
		hasV2 := strings.HasPrefix(v1, ejsoncrypto.HybridPublicKeyPrefix) || strings.HasPrefix(v2, ejsoncrypto.HybridPublicKeyPrefix)
		gotKey, err := ExtractCryptoPublicKey(doc)
		if hasV2 {
			if !errors.Is(err, ErrPublicKeyDuplicate) {
				t.Fatalf("ExtractCryptoPublicKey(%s): got (%v, %v), want ErrPublicKeyDuplicate", doc, gotKey, err)
			}
		} else if v2 == "not-a-key" {
			if !errors.Is(err, ErrPublicKeyInvalid) {
				t.Fatalf("ExtractCryptoPublicKey(%s): got (%v, %v), want ErrPublicKeyInvalid", doc, gotKey, err)
			}
		} else {
			if err != nil || gotKey.String() != v2 {
				t.Fatalf("pure v1 duplicate _public_key: got (%v, %v), want last key %q", gotKey, err, v2)
			}
			if err := CheckRotationFields(doc, false); !errors.Is(err, ErrPublicKeyDuplicate) {
				t.Fatalf("CheckRotationFields on v1 duplicate: got %v, want ErrPublicKeyDuplicate", err)
			}
		}

		// Whitespace-padded public keys fail closed for both v1 and v2.
		ws := rapid.SampledFrom([]string{" ", "\n", "\t"}).Draw(t, "ws")
		for _, rawPub := range []string{ws + v1Pub1, v1Pub1 + ws, ws + v2Pub.String(), v2Pub.String() + ws} {
			wsDoc := []byte(fmt.Sprintf(`{"_public_key":%q}`, rawPub))
			if _, err := ExtractCryptoPublicKey(wsDoc); !errors.Is(err, ErrPublicKeyInvalid) {
				t.Fatalf("ExtractCryptoPublicKey accepted whitespace-padded key %q: err=%v", rawPub, err)
			}
		}

		// 2. Trailing garbage after a valid JSON object is rejected everywhere.
		garbage := rapid.StringMatching(`[a-z0-9{}\[\],:]+`).Draw(t, "garbage")
		trailing := []byte(fmt.Sprintf(`{"_public_key":%q,%q:%q} %s`, v2Pub.String(), sess1.FieldName(), sess1.EncBase64(), garbage))
		if _, err := ExtractCryptoPublicKey(trailing); err == nil {
			t.Fatalf("ExtractCryptoPublicKey accepted trailing garbage %q", garbage)
		}
		if _, err := ExtractSessions(trailing); err == nil {
			t.Fatalf("ExtractSessions accepted trailing garbage %q", garbage)
		}
		if _, err := SkippedHybridSessionRefs(trailing); err == nil {
			t.Fatalf("SkippedHybridSessionRefs accepted trailing garbage %q", garbage)
		}

		// 3. Duplicate session fields (plain or escaped) always fail closed with ErrSessionDuplicate;
		// malformed earlier or later duplicates fail closed with ErrSessionInvalid.
		sName1 := `"` + sess1.FieldName() + `"`
		sNameEsc := `"\u005f` + sess1.FieldName()[1:] + `"`
		n1 := rapid.SampledFrom([]string{sName1, sNameEsc}).Draw(t, "sn1")
		n2 := rapid.SampledFrom([]string{sName1, sNameEsc}).Draw(t, "sn2")
		dupValidDoc := []byte(fmt.Sprintf(`{"_public_key":%q,%s:%q,%s:%q,%q:%q}`,
			v2Pub.String(), n1, sess1.EncBase64(), n2, sess1.EncBase64(), sess2.FieldName(), sess2.EncBase64()))
		if _, err := ExtractSessions(dupValidDoc); !errors.Is(err, ErrSessionDuplicate) {
			t.Fatalf("ExtractSessions on valid duplicate: got %v, want ErrSessionDuplicate", err)
		}

		invalidFirst := rapid.Bool().Draw(t, "invalidFirst")
		badVal := rapid.SampledFrom([]string{`"not-a-session"`, `123`, `null`, `""`}).Draw(t, "badVal")
		var badDupDoc []byte
		if invalidFirst {
			badDupDoc = []byte(fmt.Sprintf(`{"_public_key":%q,%s:%s,%s:%q}`, v2Pub.String(), n1, badVal, n2, sess1.EncBase64()))
		} else {
			badDupDoc = []byte(fmt.Sprintf(`{"_public_key":%q,%s:%q,%s:%s}`, v2Pub.String(), n1, sess1.EncBase64(), n2, badVal))
		}
		if _, err := ExtractSessions(badDupDoc); !errors.Is(err, ErrSessionInvalid) {
			t.Fatalf("ExtractSessions on invalid duplicate: got %v, want ErrSessionInvalid", err)
		}
	})
}

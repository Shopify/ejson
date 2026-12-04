package json

import (
	"encoding/hex"
	stdjson "encoding/json"
	"errors"
	"strings"

	ejsoncrypto "github.com/Shopify/ejson/crypto"
)

const (
	// PublicKeyField is the key name at which the public key should be
	// stored in an EJSON document.
	PublicKeyField = "_public_key"
)

// ErrPublicKeyMissing indicates that the PublicKeyField key was not found
// at the top level of the JSON document provided.
var ErrPublicKeyMissing = errors.New("public key not present in EJSON file")

// ErrPublicKeyInvalid means that the PublicKeyField key was found, but the
// value could not be parsed into a valid key.
var ErrPublicKeyInvalid = errors.New("public key has invalid format")

// ErrPublicKeyDuplicate means the PublicKeyField key appears more than once at
// the top level, so the document's recipient is ambiguous.
var ErrPublicKeyDuplicate = errors.New("public key appears more than once in EJSON file")

// ErrSessionInvalid means a top-level _ejson_v2_session_<sid> field was malformed.
var ErrSessionInvalid = errors.New("v2 session field has invalid format")

// ErrSessionDuplicate means a top-level _ejson_v2_session_<sid> field appears
// more than once at the top level.
var ErrSessionDuplicate = errors.New("v2 session field appears more than once in EJSON file")

// ErrSessionFieldCollision means a v1 document uses the top-level
// _ejson_v2_session_ prefix, which v1 never reserved, for its own data.
var ErrSessionFieldCollision = errors.New("field name is reserved for v2 session metadata")

// ExtractPublicKey finds the _public_key value in an EJSON document and
// parses it into a legacy v1 key usable with the crypto library.
func ExtractPublicKey(data []byte) (key [32]byte, err error) {
	ks, err := extractTopLevelString(data, PublicKeyField, ErrPublicKeyMissing, ErrPublicKeyInvalid)
	if err != nil {
		return key, err
	}
	if len(ks) != 64 {
		return key, ErrPublicKeyInvalid
	}
	bs, err := hex.DecodeString(ks)
	if err != nil || len(bs) != 32 {
		return key, ErrPublicKeyInvalid
	}
	copy(key[:], bs)
	return key, nil
}

// ExtractCryptoPublicKey finds the _public_key value in an EJSON document and
// parses it into a schema-aware public key (v1 legacy or v2 hybrid).
//
// Pure v1 documents retain legacy last-wins behavior for duplicate _public_key
// fields; documents involving a v2 public key fail closed with
// ErrPublicKeyDuplicate when _public_key appears more than once (comparing
// decoded JSON key names).
func ExtractCryptoPublicKey(data []byte) (ejsoncrypto.PublicKey, error) {
	parsed, err := parseTopObject(data)
	if err != nil {
		var obj map[string]stdjson.RawMessage
		if uerr := stdjson.Unmarshal(data, &obj); uerr != nil {
			return nil, uerr
		}
		return nil, ErrPublicKeyMissing
	}
	var (
		pubCount  int
		lastField topField
		hasHybrid bool
	)
	for _, f := range parsed.fields {
		if f.name != PublicKeyField {
			continue
		}
		pubCount++
		lastField = f
		var s string
		if stdjson.Unmarshal(data[f.valStart:f.valEnd], &s) == nil &&
			strings.HasPrefix(s, ejsoncrypto.HybridPublicKeyPrefix) {
			hasHybrid = true
		}
	}
	if pubCount == 0 {
		return nil, ErrPublicKeyMissing
	}
	if pubCount > 1 && hasHybrid {
		return nil, ErrPublicKeyDuplicate
	}
	var ks string
	if err := stdjson.Unmarshal(data[lastField.valStart:lastField.valEnd], &ks); err != nil {
		return nil, ErrPublicKeyInvalid
	}
	key, err := ejsoncrypto.ParsePublicKeyString(ks)
	if err != nil {
		return nil, ErrPublicKeyInvalid
	}
	return key, nil
}

// ExtractSessions parses every top-level v2 session field in document order.
// Both readers and writers require every _ejson_v2_session_<sid> field to be
// valid and unique (comparing decoded JSON key names), so a later valid record
// cannot mask an earlier malformed or duplicate one.
func ExtractSessions(data []byte) ([]ejsoncrypto.Session, error) {
	obj, err := parseTopObject(data)
	if err != nil {
		var m map[string]any
		if uerr := stdjson.Unmarshal(data, &m); uerr != nil {
			return nil, uerr
		}
		return nil, err
	}
	seen := make(map[string]struct{})
	var sessions []ejsoncrypto.Session
	for _, f := range obj.fields {
		if !strings.HasPrefix(f.name, ejsoncrypto.SessionFieldPrefix) {
			continue
		}
		var enc string
		if err := stdjson.Unmarshal(data[f.valStart:f.valEnd], &enc); err != nil {
			return nil, ErrSessionInvalid
		}
		sid := strings.TrimPrefix(f.name, ejsoncrypto.SessionFieldPrefix)
		session, err := ejsoncrypto.ParseSession(sid, enc)
		if err != nil {
			return nil, ErrSessionInvalid
		}
		if _, dup := seen[sid]; dup {
			return nil, ErrSessionDuplicate
		}
		seen[sid] = struct{}{}
		sessions = append(sessions, session)
	}
	return sessions, nil
}

// DeleteSessions removes only verified v2 session records.
func DeleteSessions(data []byte) ([]byte, error) {
	if _, err := ExtractSessions(data); err != nil {
		return nil, err
	}
	return DeleteTopLevelFieldsByPrefix(data, ejsoncrypto.SessionFieldPrefix, nil)
}

func extractTopLevelString(data []byte, field string, missingErr, invalidErr error) (string, error) {
	var obj map[string]any
	if err := stdjson.Unmarshal(data, &obj); err != nil {
		return "", err
	}
	k, ok := obj[field]
	if !ok {
		return "", missingErr
	}
	ks, ok := k.(string)
	if !ok {
		return "", invalidErr
	}
	return ks, nil
}

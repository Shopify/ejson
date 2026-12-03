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
func ExtractCryptoPublicKey(data []byte) (ejsoncrypto.PublicKey, error) {
	ks, err := extractTopLevelString(data, PublicKeyField, ErrPublicKeyMissing, ErrPublicKeyInvalid)
	if err != nil {
		return nil, err
	}
	key, err := ejsoncrypto.ParsePublicKeyString(ks)
	if err != nil {
		return nil, ErrPublicKeyInvalid
	}
	return key, nil
}

// ExtractSessions reads the effective top-level v2 session records for decryption.
// As with other decoded object fields, the last occurrence of each name wins.
func ExtractSessions(data []byte) ([]ejsoncrypto.Session, error) {
	var obj map[string]any
	if err := stdjson.Unmarshal(data, &obj); err != nil {
		return nil, err
	}
	var sessions []ejsoncrypto.Session
	for k, v := range obj {
		if !strings.HasPrefix(k, ejsoncrypto.SessionFieldPrefix) {
			continue
		}
		sid := strings.TrimPrefix(k, ejsoncrypto.SessionFieldPrefix)
		s, ok := v.(string)
		if !ok {
			return nil, ErrSessionInvalid
		}
		sess, err := ejsoncrypto.ParseSession(sid, s)
		if err != nil {
			return nil, ErrSessionInvalid
		}
		sessions = append(sessions, sess)
	}
	return sessions, nil
}

// SessionsForWrite parses every top-level v2 session field in document order.
// Unlike a reader, a writer may preserve or delete all occurrences of a name,
// so a later valid record must not hide an earlier malformed one.
func SessionsForWrite(data []byte) ([]ejsoncrypto.Session, error) {
	obj, err := parseTopObject(data)
	if err != nil {
		return nil, err
	}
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
		sessions = append(sessions, session)
	}
	return sessions, nil
}

// DeleteSessions removes only verified v2 session records.
func DeleteSessions(data []byte) ([]byte, error) {
	if _, err := SessionsForWrite(data); err != nil {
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

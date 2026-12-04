package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	// SessionFieldPrefix is the top-level JSON field prefix for v2 HPKE session
	// encapsulations: "_ejson_v2_session_<sid>".
	SessionFieldPrefix = "_ejson_v2_session_"

	hybridDataKeySize   = 32 // AES-256
	hybridNonceSize     = 12 // 96-bit big-endian counter nonce for AES-GCM
	hybridSessionIDSize = 16 // 32 lowercase hex chars = SHA-384(enc)[:16]
	hybridTagSize       = 16 // AES-GCM authentication tag, part of every ciphertext

	hybridHPKEInfoPrefix = "ejson v2\x00"
	hybridExportContext  = "ejson v2 data key"
	hybridEncapKeyBytes  = 1665 // MLKEM1024-P384 encapsulated key size
)

// Session is one edit session's HPKE encapsulation stored in a v2 EJSON
// document as `"_ejson_v2_session_<sid>": "<base64(enc)>"`.
type Session struct {
	ID  string
	Enc []byte
}

// FieldName returns the top-level JSON key name for this session.
func (s Session) FieldName() string {
	return SessionFieldPrefix + s.ID
}

// EncBase64 returns the standard base64 encoding of the HPKE encapsulation.
func (s Session) EncBase64() string {
	return base64.StdEncoding.EncodeToString(s.Enc)
}

// SessionIDFromEnc computes the 32-hex session identifier from an HPKE
// encapsulation: lowercase hex of SHA-384(enc)[:16].
func SessionIDFromEnc(enc []byte) string {
	sum := sha512.Sum384(enc)
	return hex.EncodeToString(sum[:hybridSessionIDSize])
}

// ParseSession parses a session ID and its base64-encoded encapsulation and
// verifies that the ID matches SHA-384(enc)[:16].
func ParseSession(id, encB64 string) (Session, error) {
	if !isValidSessionID(id) || encB64 == "" || strings.ContainsAny(encB64, "\r\n") {
		return Session{}, fmt.Errorf("invalid v2 session")
	}
	enc, err := base64.StdEncoding.DecodeString(encB64)
	if err != nil || len(enc) != hybridEncapKeyBytes {
		return Session{}, fmt.Errorf("invalid v2 session encapsulation")
	}
	if SessionIDFromEnc(enc) != id {
		return Session{}, fmt.Errorf("v2 session id does not match encapsulation")
	}
	return Session{ID: id, Enc: enc}, nil
}

func isValidSessionID(id string) bool {
	if len(id) != hybridSessionIDSize*2 {
		return false
	}
	for i := range len(id) {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func parseCounter(s string) (uint64, error) {
	if s == "" {
		return 0, fmt.Errorf("invalid counter")
	}
	// Reject leading zeros ("01") and signs ("+1") so canonical formatting holds.
	if len(s) > 1 && s[0] == '0' {
		return 0, fmt.Errorf("invalid counter")
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("invalid counter")
		}
	}
	return strconv.ParseUint(s, 10, 64)
}

func hybridHPKEInfo(keyID string) []byte {
	return []byte(hybridHPKEInfoPrefix + keyID)
}

func hybridCounterNonce(n uint64) [hybridNonceSize]byte {
	var nonce [hybridNonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:], n)
	return nonce
}

func hybridValueAAD(sid string, n uint64) []byte {
	return []byte("EJ[2:" + sid + ":" + strconv.FormatUint(n, 10) + ":")
}

// NewHybridSession creates one HPKE export-only session for recipientPublic
// using MLKEM1024-P384 / HKDF-SHA384 / ExportOnly, returning the Session and
// its 32-byte AES-256-GCM data key.
func NewHybridSession(recipientPublic HybridPublicKey) (Session, []byte, error) {
	if recipientPublic.key == nil {
		return Session{}, nil, fmt.Errorf("public key invalid")
	}
	enc, sender, err := hpke.NewSender(recipientPublic.key, hpke.HKDFSHA384(), hpke.ExportOnly(), hybridHPKEInfo(recipientPublic.KeyID()))
	if err != nil {
		return Session{}, nil, err
	}
	dek, err := sender.Export(hybridExportContext, hybridDataKeySize)
	if err != nil {
		return Session{}, nil, err
	}
	return Session{
		ID:  SessionIDFromEnc(enc),
		Enc: enc,
	}, dek, nil
}

// OpenHybridSession opens a Session using privateKey and exports its 32-byte
// AES-256-GCM data key.
func OpenHybridSession(privateKey HybridPrivateKey, sess Session) ([]byte, error) {
	if privateKey.key == nil || len(sess.Enc) != hybridEncapKeyBytes {
		return nil, ErrDecryptionFailed
	}
	if SessionIDFromEnc(sess.Enc) != sess.ID {
		return nil, ErrDecryptionFailed
	}
	recipient, err := hpke.NewRecipient(sess.Enc, privateKey.key, hpke.HKDFSHA384(), hpke.ExportOnly(), hybridHPKEInfo(privateKey.Public.KeyID()))
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	dek, err := recipient.Export(hybridExportContext, hybridDataKeySize)
	if err != nil || len(dek) != hybridDataKeySize {
		return nil, ErrDecryptionFailed
	}
	return dek, nil
}

// HybridEncrypter lazily creates one session key and seals each new value with a
// distinct counter nonce. Encrypt is safe for concurrent use by json.Walker.
type HybridEncrypter struct {
	peerPublic HybridPublicKey

	once    sync.Once
	initErr error
	session Session
	aead    cipher.AEAD
	used    bool
	counter atomic.Uint64

	refMu    sync.Mutex
	retained map[string]map[uint64]struct{}
}

// NewHybridEncrypter returns a session encrypter for peerPublic.
func NewHybridEncrypter(peerPublic HybridPublicKey) (*HybridEncrypter, error) {
	if peerPublic.key == nil {
		return nil, fmt.Errorf("public key invalid")
	}
	return &HybridEncrypter{
		peerPublic: peerPublic,
		retained:   make(map[string]map[uint64]struct{}),
	}, nil
}

func (e *HybridEncrypter) initSession() error {
	e.once.Do(func() {
		sess, dek, err := NewHybridSession(e.peerPublic)
		if err != nil {
			e.initErr = err
			return
		}
		e.initErr = e.useSession(sess, dek)
	})
	return e.initErr
}

// useSession must run inside e.once.
func (e *HybridEncrypter) useSession(sess Session, dek []byte) error {
	if len(dek) != hybridDataKeySize {
		return fmt.Errorf("invalid data key length")
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	e.session = sess
	e.aead = aead
	e.used = true
	return nil
}

// Encrypt seals plaintext and retains structurally valid v2 values.
func (e *HybridEncrypter) Encrypt(message []byte) ([]byte, error) {
	if ver, err := BoxedMessageVersion(message); err == nil {
		if ver != SchemaVersionHybrid {
			return nil, fmt.Errorf("v2 document cannot contain EJ[%d:...] values", ver)
		}
		sid, n, ct, err := loadHybridBoxedMessage(message)
		if err != nil {
			return nil, err
		}
		if err := e.retain(sid, n, ct); err != nil {
			return nil, err
		}
		return message, nil
	}
	return e.EncryptPlaintext(message)
}

// An empty plaintext still has a full tag. Nonces must be unique per session key.
func (e *HybridEncrypter) retain(sid string, n uint64, ct []byte) error {
	if len(ct) < hybridTagSize {
		return fmt.Errorf("truncated v2 value (%s:%d): ciphertext is shorter than its %d-byte authentication tag; restore the value or replace it with its plaintext", sid, n, hybridTagSize)
	}

	e.refMu.Lock()
	defer e.refMu.Unlock()

	counters := e.retained[sid]
	if counters == nil {
		counters = make(map[uint64]struct{})
		e.retained[sid] = counters
	}
	if _, dup := counters[n]; dup {
		return fmt.Errorf("duplicate v2 nonce (%s:%d): an encrypted value may appear only once per document; replace each extra copy with its plaintext", sid, n)
	}
	counters[n] = struct{}{}
	return nil
}

// EncryptPlaintext always encrypts message under the session key (used by
// Reencrypt after decryption).
func (e *HybridEncrypter) EncryptPlaintext(message []byte) ([]byte, error) {
	if err := e.initSession(); err != nil {
		return nil, err
	}
	n := e.counter.Add(1) - 1
	nonce := hybridCounterNonce(n)
	aad := hybridValueAAD(e.session.ID, n)
	ct := e.aead.Seal(nil, nonce[:], message, aad)
	return dumpHybridBoxedMessage(e.session.ID, n, ct), nil
}

// Session returns the newly created HPKE Session, and true if at least one
// plaintext value was encrypted in this edit session.
func (e *HybridEncrypter) Session() (Session, bool) {
	if !e.used || e.initErr != nil {
		return Session{}, false
	}
	return e.session, true
}

// ReferencedSessions returns the set of all session IDs referenced by values in
// the resulting document (both pre-existing EJ[2:...] values and the new session).
func (e *HybridEncrypter) ReferencedSessions() map[string]struct{} {
	e.refMu.Lock()
	defer e.refMu.Unlock()
	out := make(map[string]struct{}, len(e.retained)+1)
	for sid := range e.retained {
		out[sid] = struct{}{}
	}
	if e.used && e.initErr == nil {
		out[e.session.ID] = struct{}{}
	}
	return out
}

// HybridDecrypter decrypts v2 EJ[2:<sid>:<n>:<ct>] values using the document's
// _ejson_v2_session_<sid> fields and a v2 private key. Each session is opened
// at most once, and duplicate (sid, n) pairs (reused nonces) are rejected.
type HybridDecrypter struct {
	privateKey HybridPrivateKey
	sessions   map[string]Session

	mu       sync.Mutex
	aeads    map[string]cipher.AEAD
	seenPair map[sessionNonceKey]struct{}
}

type sessionNonceKey struct {
	sid string
	n   uint64
}

// NewHybridDecrypter creates a v2 decrypter for privateKey and sessions.
func NewHybridDecrypter(privateKey HybridPrivateKey, sessions []Session) (*HybridDecrypter, error) {
	if privateKey.key == nil {
		return nil, fmt.Errorf("invalid private key")
	}
	sessMap := make(map[string]Session, len(sessions))
	for _, s := range sessions {
		if !isValidSessionID(s.ID) || len(s.Enc) != hybridEncapKeyBytes {
			return nil, fmt.Errorf("invalid v2 session")
		}
		if _, dup := sessMap[s.ID]; dup {
			return nil, fmt.Errorf("duplicate v2 session %q", s.ID)
		}
		sessMap[s.ID] = s
	}
	return &HybridDecrypter{
		privateKey: privateKey,
		sessions:   sessMap,
		aeads:      make(map[string]cipher.AEAD, len(sessions)),
		seenPair:   make(map[sessionNonceKey]struct{}),
	}, nil
}

// Decrypt decrypts a v2 EJ[2:<sid>:<n>:<ct>] boxed value. Refuses EJ[1:...]
// values, missing sessions, tampered ciphertexts, and reused (sid, n) nonces.
func (d *HybridDecrypter) Decrypt(message []byte) ([]byte, error) {
	sid, n, ct, err := loadHybridBoxedMessage(message)
	if err != nil {
		return nil, err
	}
	aead, err := d.aeadForAndRecord(sid, n)
	if err != nil {
		return nil, err
	}
	nonce := hybridCounterNonce(n)
	aad := hybridValueAAD(sid, n)
	plaintext, err := aead.Open(nil, nonce[:], ct, aad)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	return plaintext, nil
}

func (d *HybridDecrypter) aeadForAndRecord(sid string, n uint64) (cipher.AEAD, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	pair := sessionNonceKey{sid: sid, n: n}
	if _, dup := d.seenPair[pair]; dup {
		return nil, fmt.Errorf("duplicate v2 nonce (%s:%d)", sid, n)
	}
	d.seenPair[pair] = struct{}{}

	if a, ok := d.aeads[sid]; ok {
		return a, nil
	}
	sess, ok := d.sessions[sid]
	if !ok {
		return nil, fmt.Errorf("missing v2 session %s", sid)
	}
	dek, err := OpenHybridSession(d.privateKey, sess)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	d.aeads[sid] = aead
	return aead, nil
}

func dumpHybridBoxedMessage(sid string, n uint64, ct []byte) []byte {
	return []byte(fmt.Sprintf("EJ[%d:%s:%d:%s]", SchemaVersionHybrid, sid, n, base64.StdEncoding.EncodeToString(ct)))
}

// HybridBoxedSessionID returns the session ID of a structurally valid v2
// EJ[2:<sid>:<n>:<ct>] value, or ("", false) if data is not one.
func HybridBoxedSessionID(data []byte) (string, bool) {
	sid, _, _, err := loadHybridBoxedMessage(data)
	if err != nil {
		return "", false
	}
	return sid, true
}

func loadHybridBoxedMessage(from []byte) (sid string, n uint64, ct []byte, err error) {
	version, fields, err := parseBoxedEnvelope(from)
	if err != nil {
		return "", 0, nil, err
	}
	if version != SchemaVersionHybrid || len(fields) != 3 {
		return "", 0, nil, fmt.Errorf("invalid message format")
	}
	if !isValidSessionID(fields[0]) {
		return "", 0, nil, fmt.Errorf("invalid session id")
	}
	n, err = parseCounter(fields[1])
	if err != nil {
		return "", 0, nil, fmt.Errorf("nonce invalid")
	}
	if strings.ContainsAny(fields[2], "\r\n") {
		return "", 0, nil, fmt.Errorf("invalid message format")
	}
	ct, err = base64.StdEncoding.DecodeString(fields[2])
	if err != nil || len(ct) == 0 {
		return "", 0, nil, fmt.Errorf("invalid message format")
	}
	return fields[0], n, ct, nil
}

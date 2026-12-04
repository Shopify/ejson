package crypto

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	// SchemaVersionLegacy is the v1 NaCl box (X25519 + XSalsa20-Poly1305) schema.
	SchemaVersionLegacy = 1
	// SchemaVersionHybrid is the v2 post-quantum hybrid HPKE + session schema.
	SchemaVersionHybrid = 2

	// SchemeLegacy names the v1 Curve25519 NaCl box scheme.
	SchemeLegacy = "v1"
	// SchemeHybrid names the v2 hybrid ML-KEM-1024 + P-384 HPKE scheme.
	SchemeHybrid = "v2"

	// HybridSuiteID identifies the v2 HPKE ciphersuite (RFC 9180 / draft-ietf-hpke-pq).
	HybridSuiteID = "hpke-mlkem1024-p384-hkdf-sha384-export-only+aes256gcm"

	// HybridKeyIDPrefix distinguishes v2 key IDs (101 chars: "ejv2-" + 96 hex SHA-384)
	// from v1 64-hex public keys in keydirs, Secret Manager, and Kubernetes Secrets.
	HybridKeyIDPrefix = "ejv2-"

	// HybridPublicKeyPrefix marks v2 hybrid public keys in _public_key.
	HybridPublicKeyPrefix = "v2:"
)

// PublicKey is a schema-aware ejson public key.
type PublicKey interface {
	Version() int
	String() string
	KeyID() string
}

// PrivateKey is a schema-aware ejson private key.
type PrivateKey interface {
	Version() int
	String() string
}

// MessageEncrypter encrypts individual JSON string values.
type MessageEncrypter interface {
	Encrypt([]byte) ([]byte, error)
}

// MessageDecrypter decrypts individual JSON string values.
type MessageDecrypter interface {
	Decrypt([]byte) ([]byte, error)
}

// LegacyPublicKey is the v1 32-byte Curve25519 public key.
type LegacyPublicKey struct {
	Key [32]byte
}

func (k LegacyPublicKey) Version() int   { return SchemaVersionLegacy }
func (k LegacyPublicKey) String() string { return hex.EncodeToString(k.Key[:]) }
func (k LegacyPublicKey) KeyID() string  { return k.String() }

// LegacyPrivateKey is the v1 32-byte Curve25519 private key.
type LegacyPrivateKey struct {
	Key [32]byte
}

func (k LegacyPrivateKey) Version() int   { return SchemaVersionLegacy }
func (k LegacyPrivateKey) String() string { return hex.EncodeToString(k.Key[:]) }

// HybridPublicKey is a v2 HPKE MLKEM1024-P384 public key (1,665 bytes).
type HybridPublicKey struct {
	key   hpke.PublicKey
	raw   []byte
	keyID string
}

func (k HybridPublicKey) Version() int { return SchemaVersionHybrid }

func (k HybridPublicKey) String() string {
	return HybridPublicKeyPrefix + base64.StdEncoding.EncodeToString(k.raw)
}

// KeyID returns "ejv2-" + lowercase hex SHA-384 of the 1,665 public-key bytes
// (101 characters: fits Secret Manager <=255, Kubernetes Secret keys <=253,
// and Linux keydir filenames <=255, and stays distinct from v1 64-hex keys).
func (k HybridPublicKey) KeyID() string { return k.keyID }

// Bytes returns a copy of the serialized RFC 9180 MLKEM1024-P384 public key bytes.
func (k HybridPublicKey) Bytes() []byte {
	out := make([]byte, len(k.raw))
	copy(out, k.raw)
	return out
}

// HybridPrivateKey is a v2 HPKE MLKEM1024-P384 private key represented by its
// compact 32-byte RFC 9180 seed (64 lowercase hex characters).
type HybridPrivateKey struct {
	Public HybridPublicKey
	key    hpke.PrivateKey
	seed   [32]byte
}

func (k HybridPrivateKey) Version() int   { return SchemaVersionHybrid }
func (k HybridPrivateKey) String() string { return hex.EncodeToString(k.seed[:]) }

// Seed returns a copy of the 32-byte RFC 9180 HPKE seed.
func (k HybridPrivateKey) Seed() []byte {
	out := make([]byte, len(k.seed))
	copy(out, k.seed[:])
	return out
}

func computeHybridKeyID(pubBytes []byte) string {
	sum := sha512.Sum384(pubBytes)
	return HybridKeyIDPrefix + hex.EncodeToString(sum[:])
}

func newHybridPublicKeyFromHPKE(pk hpke.PublicKey) HybridPublicKey {
	raw := pk.Bytes()
	buf := make([]byte, len(raw))
	copy(buf, raw)
	return HybridPublicKey{
		key:   pk,
		raw:   buf,
		keyID: computeHybridKeyID(buf),
	}
}

// NewHybridPublicKey validates and constructs a v2 hybrid public key from
// serialized RFC 9180 MLKEM1024-P384 public key bytes.
func NewHybridPublicKey(payload []byte) (HybridPublicKey, error) {
	pk, err := hpke.MLKEM1024P384().NewPublicKey(payload)
	if err != nil {
		return HybridPublicKey{}, fmt.Errorf("public key invalid")
	}
	return newHybridPublicKeyFromHPKE(pk), nil
}

// ParsePublicKeyString parses a public key in ejson document form. Legacy v1
// keys are bare 64-character hex strings. Hybrid v2 keys are v2:<base64>.
func ParsePublicKeyString(s string) (PublicKey, error) {
	if strings.HasPrefix(s, HybridPublicKeyPrefix) {
		return ParseHybridPublicKeyString(s)
	}
	return ParseLegacyPublicKeyString(s)
}

// ParseLegacyPublicKeyString parses a legacy v1 public key.
func ParseLegacyPublicKeyString(s string) (LegacyPublicKey, error) {
	var key LegacyPublicKey
	if len(s) != 64 {
		return key, fmt.Errorf("public key invalid")
	}
	bs, err := hex.DecodeString(s)
	if err != nil || len(bs) != len(key.Key) {
		return key, fmt.Errorf("public key invalid")
	}
	copy(key.Key[:], bs)
	return key, nil
}

// ParseHybridPublicKeyString parses a v2 hybrid public key ("v2:<base64>").
func ParseHybridPublicKeyString(s string) (HybridPublicKey, error) {
	if !strings.HasPrefix(s, HybridPublicKeyPrefix) {
		return HybridPublicKey{}, fmt.Errorf("public key invalid")
	}
	b64 := strings.TrimPrefix(s, HybridPublicKeyPrefix)
	if strings.ContainsAny(b64, "\r\n") {
		return HybridPublicKey{}, fmt.Errorf("public key invalid")
	}
	payload, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return HybridPublicKey{}, fmt.Errorf("public key invalid")
	}
	return NewHybridPublicKey(payload)
}

// GenerateKeypairForScheme generates a v1 or v2 ejson keypair.
func GenerateKeypairForScheme(scheme string) (PublicKey, PrivateKey, error) {
	switch normalizeScheme(scheme) {
	case SchemeLegacy:
		var kp Keypair
		if err := kp.Generate(); err != nil {
			return nil, nil, err
		}
		return LegacyPublicKey{Key: kp.Public}, LegacyPrivateKey{Key: kp.Private}, nil
	case SchemeHybrid:
		return GenerateHybridKeypair()
	default:
		return nil, nil, fmt.Errorf("unsupported key scheme %q", scheme)
	}
}

// GenerateHybridKeypair generates a v2 HPKE MLKEM1024-P384 keypair.
func GenerateHybridKeypair() (HybridPublicKey, HybridPrivateKey, error) {
	privKey, err := hpke.MLKEM1024P384().GenerateKey()
	if err != nil {
		return HybridPublicKey{}, HybridPrivateKey{}, err
	}
	return wrapHybridPrivateKey(privKey)
}

// DeriveHybridKeypair deterministically derives a v2 HPKE MLKEM1024-P384
// keypair from input keying material using RFC 9180 DeriveKeyPair.
func DeriveHybridKeypair(ikm []byte) (HybridPublicKey, HybridPrivateKey, error) {
	privKey, err := hpke.MLKEM1024P384().DeriveKeyPair(ikm)
	if err != nil {
		return HybridPublicKey{}, HybridPrivateKey{}, err
	}
	return wrapHybridPrivateKey(privKey)
}

func wrapHybridPrivateKey(privKey hpke.PrivateKey) (HybridPublicKey, HybridPrivateKey, error) {
	seed, err := privKey.Bytes()
	if err != nil {
		return HybridPublicKey{}, HybridPrivateKey{}, err
	}
	if len(seed) != 32 {
		return HybridPublicKey{}, HybridPrivateKey{}, fmt.Errorf("unexpected HPKE seed length %d", len(seed))
	}
	pub := newHybridPublicKeyFromHPKE(privKey.PublicKey())
	var out HybridPrivateKey
	out.Public = pub
	out.key = privKey
	copy(out.seed[:], seed)
	return pub, out, nil
}

// ParsePrivateKeyForPublic parses private key material for the corresponding
// public key. For v2 keys, the 32-byte seed is expanded and verified against
// the expected public key so a mismatched key fails closed immediately.
func ParsePrivateKeyForPublic(pub PublicKey, data []byte) (PrivateKey, error) {
	switch p := pub.(type) {
	case LegacyPublicKey:
		return parseLegacyPrivateKey(data)
	case HybridPublicKey:
		return parseHybridPrivateKeyForPublic(p, data)
	default:
		return nil, fmt.Errorf("unsupported key scheme")
	}
}

func parseLegacyPrivateKey(data []byte) (LegacyPrivateKey, error) {
	var key LegacyPrivateKey
	bs, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return key, err
	}
	if len(bs) != len(key.Key) {
		return key, fmt.Errorf("invalid private key")
	}
	copy(key.Key[:], bs)
	return key, nil
}

func parseHybridPrivateKeyForPublic(expected HybridPublicKey, data []byte) (HybridPrivateKey, error) {
	trimmed := strings.TrimSpace(string(data))
	bs, err := hex.DecodeString(trimmed)
	if err != nil || len(bs) != 32 {
		return HybridPrivateKey{}, fmt.Errorf("invalid private key")
	}
	privKey, err := hpke.MLKEM1024P384().NewPrivateKey(bs)
	if err != nil {
		return HybridPrivateKey{}, fmt.Errorf("invalid private key")
	}
	if !bytes.Equal(privKey.PublicKey().Bytes(), expected.raw) {
		return HybridPrivateKey{}, fmt.Errorf("private key does not match public key")
	}
	var out HybridPrivateKey
	out.Public = expected
	out.key = privKey
	copy(out.seed[:], bs)
	return out, nil
}

func normalizeScheme(scheme string) string {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "", "1", SchemeLegacy, "legacy", "classic", "nacl", "box":
		return SchemeLegacy
	case "2", SchemeHybrid, "hybrid", "pqc", "post-quantum", "postquantum", "mlkem", "ml-kem", "hpke":
		return SchemeHybrid
	default:
		return strings.ToLower(strings.TrimSpace(scheme))
	}
}

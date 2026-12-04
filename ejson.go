// Package ejson implements the primary interface to interact with ejson
// documents and keypairs. The CLI implemented by cmd/ejson is a fairly thin
// wrapper around this package.
package ejson

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/Shopify/ejson/crypto"
	"github.com/Shopify/ejson/json"
)

// GenerateKeypair creates a legacy v1 Curve25519 keypair, returning hex strings.
func GenerateKeypair() (pub string, priv string, err error) {
	var kp crypto.Keypair
	if err := kp.Generate(); err != nil {
		return "", "", err
	}
	return kp.PublicString(), kp.PrivateString(), nil
}

// GenerateKeypairForScheme creates a new ejson keypair for the named scheme
// ("v1" or "v2"). pub goes into _public_key, priv is the 64-hex private key
// (or HPKE seed for v2), and keyID is the filename/secret ID used for lookup
// (the 64-hex public key for v1; "ejv2-" + SHA-384 hex for v2, 101 chars).
func GenerateKeypairForScheme(scheme string) (pub string, priv string, keyID string, err error) {
	publicKey, privateKey, err := crypto.GenerateKeypairForScheme(scheme)
	if err != nil {
		return "", "", "", err
	}
	return publicKey.String(), privateKey.String(), publicKey.KeyID(), nil
}

// KeyIDForPublicKey computes the keydir / Secret Manager key identifier for a
// v1 or v2 _public_key string.
func KeyIDForPublicKey(pub string) (string, error) {
	parsed, err := crypto.ParsePublicKeyString(pub)
	if err != nil {
		return "", err
	}
	return parsed.KeyID(), nil
}

// Encrypt reads all contents from 'in', extracts the pubkey and encrypts any
// unencrypted string values, writing the result to 'out'.
func Encrypt(in io.Reader, out io.Writer) (int, error) {
	data, err := io.ReadAll(in)
	if err != nil {
		return -1, err
	}
	newdata, err := encryptBytes(data, false)
	if err != nil {
		return -1, err
	}
	return out.Write(newdata)
}

func encryptBytes(data []byte, forceEncrypt bool) ([]byte, error) {
	data, err := json.CollapseMultilineStringLiterals(data)
	if err != nil {
		return nil, err
	}

	pubkey, err := json.ExtractCryptoPublicKey(data)
	if err != nil {
		return nil, err
	}

	switch pub := pubkey.(type) {
	case crypto.LegacyPublicKey:
		var myKP crypto.Keypair
		if err := myKP.Generate(); err != nil {
			return nil, err
		}
		encrypter := myKP.Encrypter(pub.Key)
		action := func(msg []byte) ([]byte, error) {
			if crypto.IsHybridBoxedMessage(msg) {
				return nil, fmt.Errorf("v1 document cannot contain EJ[%d:...] values", crypto.SchemaVersionHybrid)
			}
			return encrypter.Encrypt(msg)
		}
		if forceEncrypt {
			// Every value is known plaintext, whatever it looks like.
			action = encrypter.EncryptPlaintext
		}
		walker := json.Walker{Action: action}
		return walker.Walk(data)

	case crypto.HybridPublicKey:
		// Validate even session fields that will be pruned.
		existingSessions, err := json.ExtractSessions(data)
		if err != nil {
			return nil, err
		}

		encrypter, err := crypto.NewHybridEncrypter(pub)
		if err != nil {
			return nil, err
		}
		action := encrypter.Encrypt
		if forceEncrypt {
			action = encrypter.EncryptPlaintext
		}
		walker := json.Walker{Action: action}
		newdata, err := walker.Walk(data)
		if err != nil {
			return nil, err
		}

		referenced := encrypter.ReferencedSessions()
		if sess, hasNewSession := encrypter.Session(); hasNewSession {
			newdata, err = json.InsertSession(newdata, sess)
			if err != nil {
				return nil, err
			}
		}

		var pruneCandidates bool
		for _, s := range existingSessions {
			if _, ok := referenced[s.ID]; !ok {
				pruneCandidates = true
				break
			}
		}
		if pruneCandidates {
			skippedRefs, err := json.SkippedHybridSessionRefs(newdata)
			if err != nil {
				return nil, err
			}
			skippedSessions := make(map[string]struct{}, len(skippedRefs))
			for _, ref := range skippedRefs {
				skippedSessions[ref.SessionID] = struct{}{}
			}
			newdata, err = json.DeleteTopLevelFieldsByPrefix(newdata, crypto.SessionFieldPrefix, func(fieldName string) bool {
				sid := strings.TrimPrefix(fieldName, crypto.SessionFieldPrefix)
				if _, ok := referenced[sid]; ok {
					return true
				}
				_, ok := skippedSessions[sid]
				return ok
			})
			if err != nil {
				return nil, err
			}
		}
		if err := checkHybridOutput(newdata, pub, referenced); err != nil {
			return nil, err
		}
		return newdata, nil

	default:
		return nil, fmt.Errorf("unsupported key scheme")
	}
}

// Validate the result: the walker skips raw underscore prefixes, but metadata
// readers decode field names, so an escaped metadata field may have been sealed.
func checkHybridOutput(out []byte, pub crypto.HybridPublicKey, referenced map[string]struct{}) error {
	outKey, err := json.ExtractCryptoPublicKey(out)
	if err != nil || outKey.String() != pub.String() {
		return fmt.Errorf("encrypted v2 document would be unreadable: %w", json.ErrPublicKeyInvalid)
	}
	sessions, err := json.ExtractSessions(out)
	if err != nil {
		return fmt.Errorf("encrypted v2 document would be unreadable: %w", err)
	}
	return checkSessionsPresent(referenced, sessions)
}

// checkSessionsPresent returns an error naming every referenced session ID
// that has no record in present.
func checkSessionsPresent(referenced map[string]struct{}, present []crypto.Session) error {
	have := make(map[string]struct{}, len(present))
	for _, sess := range present {
		have[sess.ID] = struct{}{}
	}
	var missing []string
	for sid := range referenced {
		if _, ok := have[sid]; !ok {
			missing = append(missing, sid)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	sort.Strings(missing)
	return fmt.Errorf("missing v2 session %s", strings.Join(missing, ", "))
}

// EncryptFileInPlace encrypts any unencrypted fields in filePath in place.
func EncryptFileInPlace(filePath string) (int, error) {
	return transformFileInPlace(filePath, func(r io.Reader, w io.Writer) (int, error) {
		return Encrypt(r, w)
	})
}

// Reencrypt decrypts all values in 'in', optionally switches _public_key to
// newPublicKey (for whole-file v1 -> v2 migration or key rotation), and
// re-encrypts every value for the resulting recipient. For a v2 input, the old
// session fields are replaced by a single fresh session.
//
// Nothing is written to 'out' if the input is refused: when _public_key
// appears more than once, when a v1 input being migrated to v2 already uses
// the _ejson_v2_session_ prefix for its own top-level fields, or when a v2
// input has a skipped (_-prefixed) field referencing a session being removed.
func Reencrypt(in io.Reader, out io.Writer, keydir, userSuppliedPrivateKey, newPublicKey string) (int, error) {
	data, err := io.ReadAll(in)
	if err != nil {
		return -1, err
	}

	sourceKey, err := json.ExtractCryptoPublicKey(data)
	if err != nil {
		return -1, err
	}
	targetKey := sourceKey
	if newPublicKey != "" {
		if targetKey, err = crypto.ParsePublicKeyString(newPublicKey); err != nil {
			return -1, json.ErrPublicKeyInvalid
		}
	}
	_, sourceIsV2 := sourceKey.(crypto.HybridPublicKey)
	_, targetIsV2 := targetKey.(crypto.HybridPublicKey)

	if err := json.CheckRotationFields(data, !sourceIsV2 && targetIsV2); err != nil {
		return -1, err
	}
	if sourceIsV2 {
		sessions, err := json.ExtractSessions(data)
		if err != nil {
			return -1, err
		}
		if err := checkNoSkippedSessionRefs(data, sessions); err != nil {
			return -1, err
		}
	}

	var decrypted bytes.Buffer
	if err := Decrypt(bytes.NewReader(data), &decrypted, keydir, userSuppliedPrivateKey); err != nil {
		return -1, err
	}

	clean := decrypted.Bytes()
	if sourceIsV2 {
		if clean, err = json.DeleteSessions(clean); err != nil {
			return -1, err
		}
	}
	if newPublicKey != "" {
		clean, err = json.ReplacePublicKey(clean, newPublicKey)
		if err != nil {
			return -1, err
		}
	}

	newdata, err := encryptBytes(clean, true)
	if err != nil {
		return -1, err
	}
	return out.Write(newdata)
}

// checkNoSkippedSessionRefs refuses to drop v2 session records that are still
// referenced by EJ[2:...] values under underscore-prefixed keys skipped by Walker.
func checkNoSkippedSessionRefs(data []byte, sessions []crypto.Session) error {
	if len(sessions) == 0 {
		return nil
	}
	removing := make(map[string]struct{}, len(sessions))
	for _, sess := range sessions {
		removing[sess.ID] = struct{}{}
	}
	refs, err := json.SkippedHybridSessionRefs(data)
	if err != nil {
		return err
	}
	for _, ref := range refs {
		if _, ok := removing[ref.SessionID]; ok {
			return fmt.Errorf("cannot remove v2 session %s: skipped field %q still references it", ref.SessionID, ref.Path)
		}
	}
	return nil
}

// ReencryptFileInPlace decrypts and re-encrypts filePath in place, optionally
// migrating it to newPublicKey and compacting v2 sessions down to one.
func ReencryptFileInPlace(filePath, keydir, userSuppliedPrivateKey, newPublicKey string) (int, error) {
	return transformFileInPlace(filePath, func(r io.Reader, w io.Writer) (int, error) {
		return Reencrypt(r, w, keydir, userSuppliedPrivateKey, newPublicKey)
	})
}

func transformFileInPlace(filePath string, fn func(io.Reader, io.Writer) (int, error)) (int, error) {
	stat, err := os.Stat(filePath)
	if err != nil {
		return -1, err
	}
	fileMode := stat.Mode()

	file, err := os.Open(filePath)
	if err != nil {
		return -1, err
	}

	var outBuffer bytes.Buffer
	written, err := fn(file, &outBuffer)
	if err != nil {
		_ = file.Close()
		return -1, err
	}
	if err = file.Close(); err != nil {
		return -1, err
	}
	if err := os.WriteFile(filePath, outBuffer.Bytes(), fileMode); err != nil {
		return -1, err
	}
	return written, nil
}

// Decrypt reads an ejson stream from 'in' and writes the decrypted data to 'out'.
// For v1 files, the private key is looked up at <keydir>/<64-hex pubkey>.
// For v2 files, the 32-byte HPKE seed (64 hex chars) is looked up at
// <keydir>/ejv2-<SHA-384 hex> and verified against _public_key.
func Decrypt(in io.Reader, out io.Writer, keydir string, userSuppliedPrivateKey string) error {
	data, err := io.ReadAll(in)
	if err != nil {
		return err
	}

	pubkey, err := json.ExtractCryptoPublicKey(data)
	if err != nil {
		return err
	}

	privkey, err := findPrivateKey(pubkey, keydir, userSuppliedPrivateKey)
	if err != nil {
		return err
	}

	var decrypter crypto.MessageDecrypter
	switch pub := pubkey.(type) {
	case crypto.LegacyPublicKey:
		legacyPriv, ok := privkey.(crypto.LegacyPrivateKey)
		if !ok {
			return fmt.Errorf("private key does not match public key")
		}
		kp := crypto.Keypair{Public: pub.Key, Private: legacyPriv.Key}
		decrypter = kp.Decrypter()

	case crypto.HybridPublicKey:
		hybridPriv, ok := privkey.(crypto.HybridPrivateKey)
		if !ok {
			return fmt.Errorf("private key does not match public key")
		}
		sessions, err := json.ExtractSessions(data)
		if err != nil {
			return err
		}
		decrypter, err = crypto.NewHybridDecrypter(hybridPriv, sessions)
		if err != nil {
			return err
		}

	default:
		return fmt.Errorf("unsupported key scheme")
	}

	walker := json.Walker{Action: decrypter.Decrypt}
	newdata, err := walker.Walk(data)
	if err != nil {
		return err
	}

	_, err = out.Write(newdata)
	return err
}

// DecryptFile decrypts filePath and returns the plaintext JSON bytes.
func DecryptFile(filePath, keydir, userSuppliedPrivateKey string) ([]byte, error) {
	if _, err := os.Stat(filePath); err != nil {
		return nil, err
	}

	file, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var outBuffer bytes.Buffer
	err = Decrypt(file, &outBuffer, keydir, userSuppliedPrivateKey)
	return outBuffer.Bytes(), err
}

func readPrivateKeyFromDisk(pubkey crypto.PublicKey, keydir string) (string, error) {
	keyFile := fmt.Sprintf("%s/%s", keydir, pubkey.KeyID())
	fileContents, err := os.ReadFile(keyFile)
	if err != nil {
		return "", fmt.Errorf("couldn't read key file (%s)", err.Error())
	}
	return string(fileContents), nil
}

func findPrivateKey(pubkey crypto.PublicKey, keydir string, userSuppliedPrivateKey string) (crypto.PrivateKey, error) {
	privkeyString := userSuppliedPrivateKey
	if privkeyString == "" {
		var err error
		privkeyString, err = readPrivateKeyFromDisk(pubkey, keydir)
		if err != nil {
			return nil, err
		}
	}
	return crypto.ParsePrivateKeyForPublic(pubkey, []byte(privkeyString))
}

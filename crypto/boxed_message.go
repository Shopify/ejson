package crypto

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	boxedMessagePrefix = "EJ["
	boxedMessageSuffix = "]"
)

// legacyMessageParser is the already-boxed test that v1 encryption has always
// used. Except for structurally valid v2 values (which v1 encryption refuses
// to enforce strict v1/v2 separation), ordinary v1 encryption must keep
// skipping exactly the strings it matches and sealing every other string, so
// it is intentionally no stricter (it ignores the version digit and does not
// decode the fields) and no looser than before v2 existed.
var legacyMessageParser = regexp.MustCompile("\\AEJ\\[(\\d):([A-Za-z0-9+=/]{44}):([A-Za-z0-9+=/]{32}):(.+)\\]\\z")

// boxedMessage dumps and loads the v1 wire format for encrypted messages. The
// schema is fairly simple:
//
//	"EJ["
//	SchemaVersion ( "1" )
//	":"
//	EncrypterPublic :: base64-encoded 32-byte key
//	":"
//	Nonce :: base64-encoded 24-byte nonce
//	":"
//	Box :: base64-encoded encrypted message
//	"]"
type boxedMessage struct {
	SchemaVersion   int
	EncrypterPublic [32]byte
	Nonce           [24]byte
	Box             []byte
}

// IsBoxedMessage tests whether a value is formatted using a supported boxed
// message format: the legacy v1 test, or a structurally valid v2 value.
func IsBoxedMessage(data []byte) bool {
	return isLegacyBoxedMessage(data) || IsHybridBoxedMessage(data)
}

// isLegacyBoxedMessage reports whether v1 encryption treats data as already
// encrypted.
func isLegacyBoxedMessage(data []byte) bool {
	return legacyMessageParser.Match(data)
}

// IsHybridBoxedMessage tests whether a value is a structurally valid v2
// EJ[2:<sid>:<n>:<ct>] value. It never overlaps with the legacy v1 test.
func IsHybridBoxedMessage(data []byte) bool {
	_, ok := HybridBoxedSessionID(data)
	return ok
}

// BoxedMessageVersion returns the schema version of an EJ[...] value, or an
// error if data does not start with EJ[ and end with ].
func BoxedMessageVersion(data []byte) (int, error) {
	version, _, err := parseBoxedEnvelope(data)
	if err != nil {
		return 0, err
	}
	return version, nil
}

// Dump dumps to the v1 wire format.
func (b *boxedMessage) Dump() []byte {
	pub := base64.StdEncoding.EncodeToString(b.EncrypterPublic[:])
	nonce := base64.StdEncoding.EncodeToString(b.Nonce[:])
	box := base64.StdEncoding.EncodeToString(b.Box)

	str := fmt.Sprintf("EJ[%d:%s:%s:%s]",
		b.SchemaVersion, pub, nonce, box)
	return []byte(str)
}

// Load restores from the v1 wire format.
func (b *boxedMessage) Load(from []byte) error {
	version, fields, err := parseBoxedEnvelope(from)
	if err != nil {
		return err
	}
	if version != SchemaVersionLegacy || len(fields) != 3 {
		return fmt.Errorf("invalid message format")
	}
	b.SchemaVersion = version

	pub, err := base64.StdEncoding.DecodeString(fields[0])
	if err != nil {
		return err
	}
	if len(pub) != 32 {
		return fmt.Errorf("public key invalid")
	}
	copy(b.EncrypterPublic[:], pub)

	nnc, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return err
	}
	if len(nnc) != 24 {
		return fmt.Errorf("nonce invalid")
	}
	copy(b.Nonce[:], nnc)

	box, err := base64.StdEncoding.DecodeString(fields[2])
	if err != nil {
		return err
	}
	b.Box = box

	return nil
}

func parseBoxedEnvelope(data []byte) (version int, fields []string, err error) {
	message := string(data)
	if !strings.HasPrefix(message, boxedMessagePrefix) || !strings.HasSuffix(message, boxedMessageSuffix) {
		return 0, nil, fmt.Errorf("invalid message format")
	}

	body := strings.TrimSuffix(strings.TrimPrefix(message, boxedMessagePrefix), boxedMessageSuffix)
	versionString, rest, ok := strings.Cut(body, ":")
	if !ok || versionString == "" || rest == "" {
		return 0, nil, fmt.Errorf("invalid message format")
	}

	version, err = parseSchemaVersion(versionString)
	if err != nil {
		return 0, nil, err
	}

	return version, strings.Split(rest, ":"), nil
}

// parseSchemaVersion parses a canonical positive base-10 schema version,
// rejecting leading zeros ("02"), signs ("+2", "-1"), and zero ("0").
func parseSchemaVersion(s string) (int, error) {
	if s == "" || s[0] < '1' || s[0] > '9' {
		return 0, fmt.Errorf("invalid message format")
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("invalid message format")
		}
	}
	return strconv.Atoi(s)
}

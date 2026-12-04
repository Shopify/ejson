package json

import (
	"bytes"
	stdjson "encoding/json"
	"fmt"
	"strings"

	ejsoncrypto "github.com/Shopify/ejson/crypto"
	"github.com/dustin/gojson"
)

type topField struct {
	name     string
	keyStart int
	colonIdx int
	valStart int
	valEnd   int
	commaIdx int
}

type topObject struct {
	start  int
	end    int
	fields []topField
}

func parseTopObject(data []byte) (topObject, error) {
	var (
		scanner    json.Scanner
		obj        = topObject{start: -1, end: -1}
		depth      int
		inKey      bool
		keyStart   int
		cur        *topField
		hasCur     bool
		expectVal  bool
		rootClosed bool
	)
	scanner.Reset()

	finishField := func(end int, commaIdx int) {
		if !hasCur {
			return
		}
		e := end
		for e > cur.valStart && isJSONSpace(data[e-1]) {
			e--
		}
		cur.valEnd = e
		cur.commaIdx = commaIdx
		obj.fields = append(obj.fields, *cur)
		cur = nil
		hasCur = false
		expectVal = false
	}

	for i, c := range data {
		v := scanner.Step(&scanner, int(c))
		switch v {
		case json.ScanError:
			return topObject{}, fmt.Errorf("invalid json")
		case json.ScanSkipSpace:
			continue
		case json.ScanBeginObject:
			if depth == 0 {
				if rootClosed {
					return topObject{}, fmt.Errorf("invalid json")
				}
				obj.start = i
			} else if depth == 1 && expectVal {
				cur.valStart = i
				expectVal = false
			}
			depth++
		case json.ScanEndObject:
			if depth == 1 {
				finishField(i, -1)
				obj.end = i
				rootClosed = true
			}
			depth--
		case json.ScanBeginArray:
			if depth == 0 {
				return topObject{}, fmt.Errorf("top-level JSON value must be an object")
			}
			if depth == 1 && expectVal {
				cur.valStart = i
				expectVal = false
			}
			depth++
		case json.ScanEndArray:
			depth--
		case json.ScanBeginLiteral:
			if depth == 0 {
				return topObject{}, fmt.Errorf("top-level JSON value must be an object")
			}
			if depth == 1 {
				if expectVal {
					cur.valStart = i
					expectVal = false
				} else if !hasCur {
					inKey = true
					keyStart = i
				}
			}
		case json.ScanObjectKey:
			if depth == 1 && inKey {
				inKey = false
				trimmed := bytes.TrimSpace(data[keyStart:i])
				var name string
				if len(trimmed) >= 2 && trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"' && bytes.IndexByte(trimmed, '\\') < 0 {
					name = string(trimmed[1 : len(trimmed)-1])
				} else if err := stdjson.Unmarshal(trimmed, &name); err != nil {
					return topObject{}, fmt.Errorf("invalid json")
				}
				cur = &topField{
					name:     name,
					keyStart: keyStart,
					colonIdx: i,
					commaIdx: -1,
				}
				hasCur = true
				expectVal = true
			}
		case json.ScanObjectValue:
			if depth == 1 {
				finishField(i, i)
			}
		case json.ScanEnd:
			if !isJSONSpace(c) {
				return topObject{}, fmt.Errorf("invalid json")
			}
		}
	}

	if scanner.EOF() == json.ScanError || obj.start < 0 || obj.end < 0 {
		return topObject{}, fmt.Errorf("invalid json")
	}
	return obj, nil
}

func isJSONSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func detectNewline(data []byte) string {
	if bytes.Contains(data, []byte("\r\n")) {
		return "\r\n"
	}
	return "\n"
}

func lineIndentAt(data []byte, pos int) (string, bool) {
	nl := bytes.LastIndexByte(data[:pos], '\n')
	if nl < 0 {
		return "", false
	}
	seg := data[nl+1 : pos]
	for _, b := range seg {
		if b != ' ' && b != '\t' {
			return "", false
		}
	}
	return string(seg), true
}

func findField(fields []topField, name string) int {
	for i := range fields {
		if fields[i].name == name {
			return i
		}
	}
	return -1
}

func (obj topObject) publicKeyField() (topField, error) {
	i := findField(obj.fields, PublicKeyField)
	if i < 0 {
		return topField{}, ErrPublicKeyMissing
	}
	if findField(obj.fields[i+1:], PublicKeyField) >= 0 {
		return topField{}, ErrPublicKeyDuplicate
	}
	return obj.fields[i], nil
}

// CheckRotationFields rejects ambiguous recipients and v1 fields reserved by v2.
func CheckRotationFields(data []byte, migratingToV2 bool) error {
	obj, err := parseTopObject(data)
	if err != nil {
		return err
	}
	if _, err := obj.publicKeyField(); err != nil {
		return err
	}
	if migratingToV2 {
		for _, f := range obj.fields {
			if strings.HasPrefix(f.name, ejsoncrypto.SessionFieldPrefix) {
				return fmt.Errorf("cannot migrate to v2: %w: %q", ErrSessionFieldCollision, f.name)
			}
		}
	}
	return nil
}

// ReplacePublicKey replaces the unique decoded _public_key value in place.
func ReplacePublicKey(data []byte, value string) ([]byte, error) {
	obj, err := parseTopObject(data)
	if err != nil {
		return nil, err
	}
	f, err := obj.publicKeyField()
	if err != nil {
		return nil, err
	}
	quoted, err := quoteBytes([]byte(value))
	if err != nil {
		return nil, err
	}
	return splice(data, f.valStart, f.valEnd, quoted), nil
}

// InsertSession adds a new session after the last session field, or after _public_key.
func InsertSession(data []byte, session ejsoncrypto.Session) ([]byte, error) {
	obj, err := parseTopObject(data)
	if err != nil {
		return nil, err
	}
	key := session.FieldName()
	idx := findField(obj.fields, PublicKeyField)
	for i, f := range obj.fields {
		if f.name == key {
			return nil, fmt.Errorf("v2 session field already exists: %q", key)
		}
		if strings.HasPrefix(f.name, ejsoncrypto.SessionFieldPrefix) {
			idx = i
		}
	}
	if idx < 0 {
		return nil, ErrPublicKeyMissing
	}
	quotedKey, err := quoteBytes([]byte(key))
	if err != nil {
		return nil, err
	}
	rawVal, err := quoteBytes([]byte(session.EncBase64()))
	if err != nil {
		return nil, err
	}
	return insertAfter(data, obj.fields[idx], quotedKey, rawVal), nil
}

// DeleteTopLevelField removes a top-level key and its value from a JSON object
// without reformatting unrelated keys. No-op if key is absent.
func DeleteTopLevelField(data []byte, key string) ([]byte, error) {
	obj, err := parseTopObject(data)
	if err != nil {
		return nil, err
	}
	idx := findField(obj.fields, key)
	if idx < 0 {
		return data, nil
	}
	if len(obj.fields) == 1 {
		return splice(data, obj.fields[0].keyStart, obj.fields[0].valEnd, nil), nil
	}
	if idx < len(obj.fields)-1 {
		return splice(data, obj.fields[idx].keyStart, obj.fields[idx+1].keyStart, nil), nil
	}
	prev := obj.fields[idx-1]
	return splice(data, prev.valEnd, obj.fields[idx].valEnd, nil), nil
}

// DeleteTopLevelFieldsByPrefix removes every top-level field whose name starts
// with prefix and does not satisfy keep(name).
func DeleteTopLevelFieldsByPrefix(data []byte, prefix string, keep func(name string) bool) ([]byte, error) {
	obj, err := parseTopObject(data)
	if err != nil {
		return nil, err
	}
	var toDelete []string
	for _, f := range obj.fields {
		if strings.HasPrefix(f.name, prefix) && (keep == nil || !keep(f.name)) {
			toDelete = append(toDelete, f.name)
		}
	}
	out := data
	for _, name := range toDelete {
		out, err = DeleteTopLevelField(out, name)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// SkippedSessionRef records a string value skipped by Walker (under an
// underscore-prefixed key) that holds a structurally valid v2 ciphertext.
type SkippedSessionRef struct {
	Path      string
	SessionID string
}

// SkippedHybridSessionRefs returns every string value skipped by Walker that
// holds a structurally valid v2 EJ[2:<sid>:<n>:<ct>] ciphertext, in document
// order. It mirrors Walker's raw-underscore scoping rules so every v2 value in
// a document is accounted for by either Walker or this scan.
func SkippedHybridSessionRefs(data []byte) ([]SkippedSessionRef, error) {
	type keySpan struct {
		start int
		end   int
	}
	type frame struct {
		isComment bool
		key       keySpan
	}
	var (
		scanner      json.Scanner
		inLiteral    bool
		literalStart int
		isComment    bool
		curKey       keySpan
		stack        []frame
		refs         []SkippedSessionRef
	)
	scanner.Reset()

	unquoteKey := func(span keySpan) (string, error) {
		if span.end <= span.start {
			return "", nil
		}
		unquoted, ok := json.UnquoteBytes(bytes.TrimSpace(data[span.start:span.end]))
		if !ok {
			return "", fmt.Errorf("invalid json")
		}
		return string(unquoted), nil
	}

	formatPath := func() (string, error) {
		parts := make([]string, 0, len(stack)+1)
		for _, f := range stack {
			k, err := unquoteKey(f.key)
			if err != nil {
				return "", err
			}
			if k != "" {
				parts = append(parts, k)
			}
		}
		k, err := unquoteKey(curKey)
		if err != nil {
			return "", err
		}
		if k != "" {
			parts = append(parts, k)
		}
		return strings.Join(parts, "."), nil
	}

	for i, c := range data {
		v := scanner.Step(&scanner, int(c))
		switch v {
		case json.ScanContinue, json.ScanSkipSpace:
			// Advance.
		case json.ScanBeginLiteral:
			inLiteral = true
			literalStart = i
		case json.ScanObjectKey:
			inLiteral = false
			isComment = data[literalStart+1] == '_'
			curKey = keySpan{start: literalStart, end: i}
		case json.ScanBeginObject:
			// Underscore keys do not propagate into child objects, matching Walker.
			stack = append(stack, frame{isComment: isComment, key: curKey})
			isComment = false
			curKey = keySpan{}
		case json.ScanBeginArray:
			// Arrays inherit their referencing key's comment state, matching Walker.
			stack = append(stack, frame{isComment: isComment, key: curKey})
			curKey = keySpan{}
		case json.ScanError:
			return nil, fmt.Errorf("invalid json")
		case json.ScanEnd:
			if !isJSONSpace(c) {
				return nil, fmt.Errorf("invalid json")
			}
		default:
			if inLiteral {
				inLiteral = false
				if isComment && data[literalStart] == '"' {
					unquoted, ok := json.UnquoteBytes(bytes.TrimSpace(data[literalStart:i]))
					if !ok {
						return nil, fmt.Errorf("invalid json")
					}
					if sid, ok := ejsoncrypto.HybridBoxedSessionID(unquoted); ok {
						path, err := formatPath()
						if err != nil {
							return nil, err
						}
						refs = append(refs, SkippedSessionRef{
							Path:      path,
							SessionID: sid,
						})
					}
				}
			}
			if v == json.ScanEndObject || v == json.ScanEndArray {
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				isComment = top.isComment
				curKey = top.key
			}
		}
	}
	if scanner.EOF() == json.ScanError {
		return nil, fmt.Errorf("invalid json")
	}
	return refs, nil
}

func insertAfter(data []byte, anchor topField, quotedKey, rawVal []byte) []byte {
	sep := string(data[anchor.colonIdx:anchor.valStart])
	nl := detectNewline(data)

	var insertion []byte
	if indent, ok := lineIndentAt(data, anchor.keyStart); ok {
		insertion = []byte("," + nl + indent + string(quotedKey) + sep + string(rawVal))
	} else {
		commaSep := ", "
		if anchor.commaIdx >= 0 && anchor.commaIdx+1 < len(data) && !isJSONSpace(data[anchor.commaIdx+1]) {
			commaSep = ","
		} else if len(sep) == 1 {
			commaSep = ","
		}
		insertion = []byte(commaSep + string(quotedKey) + sep + string(rawVal))
	}
	return splice(data, anchor.valEnd, anchor.valEnd, insertion)
}

func splice(data []byte, start, end int, insert []byte) []byte {
	out := make([]byte, 0, len(data)-(end-start)+len(insert))
	out = append(out, data[:start]...)
	out = append(out, insert...)
	out = append(out, data[end:]...)
	return out
}

package json

import (
	"bytes"
	stdjson "encoding/json"
	"fmt"
	"strings"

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
				var name string
				if err := stdjson.Unmarshal(bytes.TrimSpace(data[keyStart:i]), &name); err != nil {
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
			if obj.start < 0 || obj.end < 0 {
				return topObject{}, fmt.Errorf("invalid json")
			}
			return obj, nil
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

// TopLevelFieldNames returns the decoded name of every top-level field in
// document order. A name that appears more than once is returned each time.
func TopLevelFieldNames(data []byte) ([]string, error) {
	obj, err := parseTopObject(data)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(obj.fields))
	for i, f := range obj.fields {
		names[i] = f.name
	}
	return names, nil
}

// SetTopLevelStringField sets a top-level string field without reformatting
// unrelated keys. If key exists, its value is updated in place. Otherwise it
// is inserted right after afterKey (or after the last field with afterPrefix
// when afterKey is empty, falling back to _public_key).
func SetTopLevelStringField(data []byte, afterKey, key, value string) ([]byte, error) {
	obj, err := parseTopObject(data)
	if err != nil {
		return nil, err
	}
	quotedVal, err := quoteBytes([]byte(value))
	if err != nil {
		return nil, err
	}

	if idx := findField(obj.fields, key); idx >= 0 {
		f := obj.fields[idx]
		return splice(data, f.valStart, f.valEnd, quotedVal), nil
	}

	return insertTopLevelRawField(data, obj, afterKey, key, quotedVal)
}

// InsertTopLevelStringAfterPrefix inserts key/value right after the last
// top-level field matching prefix (or after fallbackKey if none match), or
// updates key in place if it already exists.
func InsertTopLevelStringAfterPrefix(data []byte, prefix, fallbackKey, key, value string) ([]byte, error) {
	obj, err := parseTopObject(data)
	if err != nil {
		return nil, err
	}
	quotedVal, err := quoteBytes([]byte(value))
	if err != nil {
		return nil, err
	}
	if idx := findField(obj.fields, key); idx >= 0 {
		f := obj.fields[idx]
		return splice(data, f.valStart, f.valEnd, quotedVal), nil
	}
	afterKey := fallbackKey
	for _, f := range obj.fields {
		if strings.HasPrefix(f.name, prefix) {
			afterKey = f.name
		}
	}
	return insertTopLevelRawField(data, obj, afterKey, key, quotedVal)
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

func findAnchor(fields []topField, afterKey string) int {
	if idx := findField(fields, afterKey); idx >= 0 {
		return idx
	}
	if idx := findField(fields, PublicKeyField); idx >= 0 {
		return idx
	}
	if len(fields) > 0 {
		return 0
	}
	return -1
}

func insertTopLevelRawField(data []byte, obj topObject, afterKey, key string, rawVal []byte) ([]byte, error) {
	quotedKey, err := quoteBytes([]byte(key))
	if err != nil {
		return nil, err
	}

	if len(obj.fields) == 0 {
		entry := append(append(quotedKey, []byte(": ")...), rawVal...)
		return splice(data, obj.start+1, obj.start+1, entry), nil
	}

	anchorIdx := findAnchor(obj.fields, afterKey)
	anchor := obj.fields[anchorIdx]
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
	return splice(data, anchor.valEnd, anchor.valEnd, insertion), nil
}

func splice(data []byte, start, end int, insert []byte) []byte {
	out := make([]byte, 0, len(data)-(end-start)+len(insert))
	out = append(out, data[:start]...)
	out = append(out, insert...)
	out = append(out, data[end:]...)
	return out
}

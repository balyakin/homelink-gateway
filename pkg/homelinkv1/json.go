package homelinkv1

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// JSONKind identifies the only JSON value kind accepted at a shape node.
type JSONKind uint8

const (
	// JSONObject requires an object.
	JSONObject JSONKind = iota + 1
	// JSONArray requires an array.
	JSONArray
	// JSONString requires a string.
	JSONString
	// JSONNumber requires a number.
	JSONNumber
	// JSONBool requires a boolean.
	JSONBool
)

// JSONField specifies one exact object member.
type JSONField struct {
	Shape    JSONShape
	Required bool
}

// JSONShape is an immutable strict JSON schema used by protocol boundaries.
// Fields is meaningful for objects and Element for arrays. Nullable is false
// for every HomeLink/1 DTO field but remains explicit for pointer-bearing DTOs.
type JSONShape struct {
	Kind     JSONKind
	Fields   map[string]JSONField
	Element  *JSONShape
	Nullable bool
}

// StrictDecode validates an exact JSON shape and then decodes one document into target.
func StrictDecode(data []byte, shape JSONShape, target any) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("%w: invalid UTF-8", ErrInvalidJSON)
	}
	if err := validateStringEncoding(data); err != nil {
		return fmt.Errorf("%w: string encoding", ErrInvalidJSON)
	}
	if target == nil || reflect.ValueOf(target).Kind() != reflect.Pointer || reflect.ValueOf(target).IsNil() {
		return fmt.Errorf("%w: target must be a non-nil pointer", ErrInvalidJSON)
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := validateJSONValue(decoder, shape, "$", false); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidJSON, err)
	}
	if token, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return fmt.Errorf("%w: trailing token %T", ErrInvalidJSON, token)
		}
		return fmt.Errorf("%w: trailing data", ErrInvalidJSON)
	}

	typedDecoder := json.NewDecoder(bytes.NewReader(data))
	typedDecoder.DisallowUnknownFields()
	if err := typedDecoder.Decode(target); err != nil {
		return fmt.Errorf("%w: typed decode", ErrInvalidJSON)
	}
	var trailing any
	if err := typedDecoder.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("%w: trailing document", ErrInvalidJSON)
	}
	return nil
}

func validateJSONValue(decoder *json.Decoder, shape JSONShape, path string, tokenReady bool) error {
	var (
		token json.Token
		err   error
	)
	if tokenReady {
		return fmt.Errorf("internal token ownership violation")
	}
	token, err = decoder.Token()
	if err != nil {
		return fmt.Errorf("%s: read value", path)
	}
	if token == nil {
		if shape.Nullable {
			return nil
		}
		return fmt.Errorf("%s: null is not allowed", path)
	}

	switch value := token.(type) {
	case json.Delim:
		switch value {
		case '{':
			if shape.Kind != JSONObject {
				return fmt.Errorf("%s: expected different value kind", path)
			}
			return validateJSONObject(decoder, shape, path)
		case '[':
			if shape.Kind != JSONArray || shape.Element == nil {
				return fmt.Errorf("%s: expected different value kind", path)
			}
			index := 0
			for decoder.More() {
				if err := validateJSONValue(decoder, *shape.Element, fmt.Sprintf("%s[%d]", path, index), false); err != nil {
					return err
				}
				index++
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim(']') {
				return fmt.Errorf("%s: unterminated array", path)
			}
			return nil
		default:
			return fmt.Errorf("%s: unexpected delimiter", path)
		}
	case string:
		if shape.Kind != JSONString {
			return fmt.Errorf("%s: expected different value kind", path)
		}
	case json.Number:
		if shape.Kind != JSONNumber {
			return fmt.Errorf("%s: expected different value kind", path)
		}
	case bool:
		if shape.Kind != JSONBool {
			return fmt.Errorf("%s: expected different value kind", path)
		}
	default:
		return fmt.Errorf("%s: unsupported value kind", path)
	}
	return nil
}

func validateJSONObject(decoder *json.Decoder, shape JSONShape, path string) error {
	seen := make(map[string]struct{}, len(shape.Fields))
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return fmt.Errorf("%s: read object key", path)
		}
		key, ok := keyToken.(string)
		if !ok {
			return fmt.Errorf("%s: object key is not a string", path)
		}
		if _, duplicate := seen[key]; duplicate {
			return fmt.Errorf("%s: duplicate field %q", path, key)
		}
		field, known := shape.Fields[key]
		if !known {
			for expected := range shape.Fields {
				if strings.EqualFold(key, expected) {
					return fmt.Errorf("%s: field case mismatch", path)
				}
			}
			return fmt.Errorf("%s: unknown field", path)
		}
		seen[key] = struct{}{}
		if err := validateJSONValue(decoder, field.Shape, path+"."+key, false); err != nil {
			return err
		}
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') {
		return fmt.Errorf("%s: unterminated object", path)
	}
	for name, field := range shape.Fields {
		if field.Required {
			if _, ok := seen[name]; !ok {
				return fmt.Errorf("%s: missing required field %q", path, name)
			}
		}
	}
	return nil
}

func validateStringEncoding(data []byte) error {
	for index := 0; index < len(data); index++ {
		if data[index] != '"' {
			continue
		}
		index++
		for index < len(data) && data[index] != '"' {
			if data[index] < 0x20 {
				return fmt.Errorf("unescaped control byte")
			}
			if data[index] != '\\' {
				_, width := utf8.DecodeRune(data[index:])
				index += width
				continue
			}
			index++
			if index >= len(data) {
				return fmt.Errorf("unfinished escape")
			}
			switch data[index] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				index++
			case 'u':
				first, next, err := decodeUnicodeEscape(data, index)
				if err != nil {
					return err
				}
				index = next + 1
				if utf16.IsSurrogate(rune(first)) {
					if first < 0xd800 || first > 0xdbff || index+1 >= len(data) || data[index] != '\\' || data[index+1] != 'u' {
						return fmt.Errorf("lone surrogate")
					}
					second, secondNext, secondErr := decodeUnicodeEscape(data, index+1)
					if secondErr != nil || second < 0xdc00 || second > 0xdfff {
						return fmt.Errorf("invalid surrogate pair")
					}
					index = secondNext + 1
				}
			default:
				return fmt.Errorf("invalid escape")
			}
		}
		if index >= len(data) {
			return fmt.Errorf("unterminated string")
		}
	}
	return nil
}

func decodeUnicodeEscape(data []byte, uIndex int) (uint16, int, error) {
	if uIndex+4 >= len(data) {
		return 0, uIndex, fmt.Errorf("short unicode escape")
	}
	var value uint16
	for offset := 1; offset <= 4; offset++ {
		character := data[uIndex+offset]
		value <<= 4
		switch {
		case character >= '0' && character <= '9':
			value |= uint16(character - '0')
		case character >= 'a' && character <= 'f':
			value |= uint16(character-'a') + 10
		case character >= 'A' && character <= 'F':
			value |= uint16(character-'A') + 10
		default:
			return 0, uIndex, fmt.Errorf("invalid unicode escape")
		}
	}
	return value, uIndex + 4, nil
}

func objectShape(fields map[string]JSONField) JSONShape {
	return JSONShape{Kind: JSONObject, Fields: fields}
}

func required(shape JSONShape) JSONField {
	return JSONField{Shape: shape, Required: true}
}

func optional(shape JSONShape) JSONField {
	return JSONField{Shape: shape}
}

func stringShape() JSONShape { return JSONShape{Kind: JSONString} }
func numberShape() JSONShape { return JSONShape{Kind: JSONNumber} }
func boolShape() JSONShape   { return JSONShape{Kind: JSONBool} }

func arrayShape(element JSONShape) JSONShape {
	return JSONShape{Kind: JSONArray, Element: &element}
}

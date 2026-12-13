package protocol

import (
	"errors"
	"fmt"
	"math/big"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	// MaxSafeInt is 2^53 - 1 (MIP-01 safe integer upper bound).
	MaxSafeInt int64 = 9007199254740991
	// MinSafeInt is -(2^53 - 1) (MIP-01 safe integer lower bound).
	MinSafeInt int64 = -9007199254740991
)

var (
	ErrInvalidJSON       = errors.New("invalid json")
	ErrDuplicateKey      = errors.New("duplicate object key")
	ErrLoneSurrogate     = errors.New("lone utf-16 surrogate")
	ErrNonIntegerNumber  = errors.New("non-integer json number")
	ErrNumberOutOfRange  = errors.New("json number outside safe integer range")
	ErrJSONDepthExceeded = errors.New("json nesting depth exceeded")
)

// ParseStrictJSON parses a UTF-8 JSON document enforcing all MIP-01 input rules:
// - valid UTF-8
// - bounded nesting depth (outermost object/array has depth 1; scalars add 0)
// - no duplicate object keys at any depth
// - no lone UTF-16 surrogates
// - exact safe integers only in [-9007199254740991, 9007199254740991] (checked before float rounding)
// - integer-valued decimal/exponent literals (e.g. 1.0, 1e2) and -0 canonicalize to int64
//
// Returned Go types are strictly: nil, bool, int64, string, []any, map[string]any.
func ParseStrictJSON(data []byte, maxDepth int) (any, error) {
	if maxDepth <= 0 {
		return nil, fmt.Errorf("%w: maxDepth must be positive", ErrJSONDepthExceeded)
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%w: invalid utf-8", ErrInvalidJSON)
	}
	p := &jsonParser{
		src:      data,
		maxDepth: maxDepth,
	}
	p.skipWS()
	val, err := p.parseValue(0)
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.pos != len(p.src) {
		return nil, fmt.Errorf("%w: trailing content at offset %d", ErrInvalidJSON, p.pos)
	}
	return val, nil
}

type jsonParser struct {
	src      []byte
	pos      int
	maxDepth int
}

func (p *jsonParser) skipWS() {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *jsonParser) parseValue(depth int) (any, error) {
	if p.pos >= len(p.src) {
		return nil, fmt.Errorf("%w: unexpected end of input", ErrInvalidJSON)
	}
	switch p.src[p.pos] {
	case '{':
		return p.parseObject(depth + 1)
	case '[':
		return p.parseArray(depth + 1)
	case '"':
		return p.parseString()
	case 't':
		return p.parseLiteral("true", true)
	case 'f':
		return p.parseLiteral("false", false)
	case 'n':
		return p.parseLiteral("null", nil)
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		return p.parseNumber()
	default:
		return nil, fmt.Errorf("%w: unexpected byte 0x%02x at offset %d", ErrInvalidJSON, p.src[p.pos], p.pos)
	}
}

func (p *jsonParser) parseLiteral(lit string, val any) (any, error) {
	if p.pos+len(lit) > len(p.src) || string(p.src[p.pos:p.pos+len(lit)]) != lit {
		return nil, fmt.Errorf("%w: expected %s at offset %d", ErrInvalidJSON, lit, p.pos)
	}
	p.pos += len(lit)
	return val, nil
}

func (p *jsonParser) parseObject(depth int) (map[string]any, error) {
	if depth > p.maxDepth {
		return nil, ErrJSONDepthExceeded
	}
	p.pos++ // '{'
	p.skipWS()
	obj := make(map[string]any)
	if p.pos < len(p.src) && p.src[p.pos] == '}' {
		p.pos++
		return obj, nil
	}
	for {
		if p.pos >= len(p.src) || p.src[p.pos] != '"' {
			return nil, fmt.Errorf("%w: expected object key string at offset %d", ErrInvalidJSON, p.pos)
		}
		key, err := p.parseString()
		if err != nil {
			return nil, err
		}
		if _, exists := obj[key]; exists {
			return nil, fmt.Errorf("%w: %q", ErrDuplicateKey, key)
		}
		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != ':' {
			return nil, fmt.Errorf("%w: expected ':' at offset %d", ErrInvalidJSON, p.pos)
		}
		p.pos++
		p.skipWS()
		val, err := p.parseValue(depth)
		if err != nil {
			return nil, err
		}
		obj[key] = val
		p.skipWS()
		if p.pos >= len(p.src) {
			return nil, fmt.Errorf("%w: unterminated object", ErrInvalidJSON)
		}
		if p.src[p.pos] == '}' {
			p.pos++
			return obj, nil
		}
		if p.src[p.pos] != ',' {
			return nil, fmt.Errorf("%w: expected ',' or '}' at offset %d", ErrInvalidJSON, p.pos)
		}
		p.pos++
		p.skipWS()
	}
}

func (p *jsonParser) parseArray(depth int) ([]any, error) {
	if depth > p.maxDepth {
		return nil, ErrJSONDepthExceeded
	}
	p.pos++ // '['
	p.skipWS()
	arr := make([]any, 0)
	if p.pos < len(p.src) && p.src[p.pos] == ']' {
		p.pos++
		return arr, nil
	}
	for {
		val, err := p.parseValue(depth)
		if err != nil {
			return nil, err
		}
		arr = append(arr, val)
		p.skipWS()
		if p.pos >= len(p.src) {
			return nil, fmt.Errorf("%w: unterminated array", ErrInvalidJSON)
		}
		if p.src[p.pos] == ']' {
			p.pos++
			return arr, nil
		}
		if p.src[p.pos] != ',' {
			return nil, fmt.Errorf("%w: expected ',' or ']' at offset %d", ErrInvalidJSON, p.pos)
		}
		p.pos++
		p.skipWS()
	}
}

func (p *jsonParser) parseString() (string, error) {
	p.pos++ // opening '"'
	var b strings.Builder
	start := p.pos
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		if c == '"' {
			b.Write(p.src[start:p.pos])
			p.pos++
			return b.String(), nil
		}
		if c < 0x20 {
			return "", fmt.Errorf("%w: unescaped control character 0x%02x at offset %d", ErrInvalidJSON, c, p.pos)
		}
		if c == '\\' {
			b.Write(p.src[start:p.pos])
			p.pos++
			if p.pos >= len(p.src) {
				return "", fmt.Errorf("%w: unterminated escape", ErrInvalidJSON)
			}
			esc := p.src[p.pos]
			p.pos++
			switch esc {
			case '"', '\\', '/':
				b.WriteByte(esc)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				u1, err := p.parseHex4()
				if err != nil {
					return "", err
				}
				if u1 >= 0xD800 && u1 <= 0xDBFF {
					// High surrogate MUST be followed immediately by \uXXXX low surrogate.
					if p.pos+2 > len(p.src) || p.src[p.pos] != '\\' || p.src[p.pos+1] != 'u' {
						return "", ErrLoneSurrogate
					}
					p.pos += 2
					u2, err := p.parseHex4()
					if err != nil {
						return "", err
					}
					if u2 < 0xDC00 || u2 > 0xDFFF {
						return "", ErrLoneSurrogate
					}
					r := utf16.DecodeRune(rune(u1), rune(u2))
					b.WriteRune(r)
				} else if u1 >= 0xDC00 && u1 <= 0xDFFF {
					return "", ErrLoneSurrogate
				} else {
					b.WriteRune(rune(u1))
				}
			default:
				return "", fmt.Errorf("%w: invalid escape \\%c", ErrInvalidJSON, esc)
			}
			start = p.pos
			continue
		}
		p.pos++
	}
	return "", fmt.Errorf("%w: unterminated string", ErrInvalidJSON)
}

func (p *jsonParser) parseHex4() (uint16, error) {
	if p.pos+4 > len(p.src) {
		return 0, fmt.Errorf("%w: short \\u escape", ErrInvalidJSON)
	}
	var val uint16
	for i := 0; i < 4; i++ {
		c := p.src[p.pos+i]
		val <<= 4
		switch {
		case c >= '0' && c <= '9':
			val |= uint16(c - '0')
		case c >= 'a' && c <= 'f':
			val |= uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			val |= uint16(c-'A') + 10
		default:
			return 0, fmt.Errorf("%w: invalid hex in \\u escape", ErrInvalidJSON)
		}
	}
	p.pos += 4
	return val, nil
}

func (p *jsonParser) parseNumber() (int64, error) {
	start := p.pos
	neg := false
	if p.src[p.pos] == '-' {
		neg = true
		p.pos++
		if p.pos >= len(p.src) {
			return 0, fmt.Errorf("%w: bare '-'", ErrInvalidJSON)
		}
	}

	intStart := p.pos
	if p.src[p.pos] == '0' {
		p.pos++
		if p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			return 0, fmt.Errorf("%w: leading zero in number", ErrInvalidJSON)
		}
	} else if p.src[p.pos] >= '1' && p.src[p.pos] <= '9' {
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
	} else {
		return 0, fmt.Errorf("%w: invalid number at offset %d", ErrInvalidJSON, start)
	}
	intPart := string(p.src[intStart:p.pos])

	var fracPart string
	if p.pos < len(p.src) && p.src[p.pos] == '.' {
		p.pos++
		fracStart := p.pos
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
		if p.pos == fracStart {
			return 0, fmt.Errorf("%w: empty fractional part", ErrInvalidJSON)
		}
		fracPart = string(p.src[fracStart:p.pos])
	}

	var expVal int64
	hasExp := false
	if p.pos < len(p.src) && (p.src[p.pos] == 'e' || p.src[p.pos] == 'E') {
		hasExp = true
		p.pos++
		expNeg := false
		if p.pos < len(p.src) && (p.src[p.pos] == '+' || p.src[p.pos] == '-') {
			expNeg = p.src[p.pos] == '-'
			p.pos++
		}
		expStart := p.pos
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
		if p.pos == expStart {
			return 0, fmt.Errorf("%w: empty exponent", ErrInvalidJSON)
		}
		// Parse exponent bounded safely; any huge exponent is handled below.
		expBig, ok := new(big.Int).SetString(string(p.src[expStart:p.pos]), 10)
		if !ok {
			return 0, fmt.Errorf("%w: invalid exponent", ErrInvalidJSON)
		}
		if expNeg {
			expBig.Neg(expBig)
		}
		// Clamp huge exponents safely when checking exact integer/range.
		const expLimit = 100000
		if expBig.Cmp(big.NewInt(expLimit)) > 0 {
			expVal = expLimit
		} else if expBig.Cmp(big.NewInt(-expLimit)) < 0 {
			expVal = -expLimit
		} else {
			expVal = expBig.Int64()
		}
	}

	return exactSafeInt(neg, intPart, fracPart, hasExp, expVal)
}

// exactSafeInt checks exact mathematical integrality and [-MaxSafeInt, MaxSafeInt]
// bounds purely on decimal digits without any lossy IEEE-754 float conversion.
func exactSafeInt(neg bool, intPart, fracPart string, hasExp bool, exp int64) (int64, error) {
	// Combine all digits and track decimal point shift: value = digits * 10^(exp - len(fracPart)).
	digits := intPart + fracPart
	// Strip leading zeros.
	digits = strings.TrimLeft(digits, "0")
	if digits == "" {
		// Exact zero (including -0, 0.0, 0e999, -0.0e-5) canonicalizes to 0.
		return 0, nil
	}
	// Strip trailing zeros, increasing exponent accordingly.
	trimmed := strings.TrimRight(digits, "0")
	trailingZeros := int64(len(digits) - len(trimmed))
	scale := -int64(len(fracPart)) + trailingZeros
	if hasExp {
		scale += exp
	}

	// If scale < 0, there is at least one non-zero digit after the decimal point -> non-integer!
	if scale < 0 {
		return 0, ErrNonIntegerNumber
	}

	// Total decimal digits of integer value = len(trimmed) + scale.
	// MaxSafeInt (9007199254740991) has 16 digits.
	totalDigits := int64(len(trimmed)) + scale
	if totalDigits > 16 {
		return 0, ErrNumberOutOfRange
	}

	full := trimmed + strings.Repeat("0", int(scale))
	var n int64
	for i := 0; i < len(full); i++ {
		n = n*10 + int64(full[i]-'0')
	}
	if n > MaxSafeInt {
		return 0, ErrNumberOutOfRange
	}
	if neg {
		n = -n
	}
	return n, nil
}

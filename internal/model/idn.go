package model

import (
	"errors"
	"math"
	"net"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	punycodeBase        = 36
	punycodeTMin        = 1
	punycodeTMax        = 26
	punycodeSkew        = 38
	punycodeDamp        = 700
	punycodeInitialBias = 72
	punycodeInitialN    = 0x80
	punycodeDelimiter   = '-'
)

var errInvalidPunycode = errors.New("invalid punycode label")

func punycodeAdapt(delta, numPoints int, firstTime bool) int {
	if firstTime {
		delta /= punycodeDamp
	} else {
		delta /= 2
	}
	delta += delta / numPoints
	k := 0
	for delta > ((punycodeBase-punycodeTMin)*punycodeTMax)/2 {
		delta /= punycodeBase - punycodeTMin
		k += punycodeBase
	}
	return k + (((punycodeBase-punycodeTMin+1)*delta)/(delta+punycodeSkew))
}

func encodePunycodeDigit(d int) byte {
	if d < 26 {
		return byte('a' + d)
	}
	return byte('0' + (d - 26))
}

func decodePunycodeDigit(b byte) (int, bool) {
	switch {
	case b >= 'a' && b <= 'z':
		return int(b - 'a'), true
	case b >= 'A' && b <= 'Z':
		return int(b - 'A'), true
	case b >= '0' && b <= '9':
		return int(b-'0') + 26, true
	default:
		return 0, false
	}
}

// punycodeEncode encodes a Unicode label with at least one non-ASCII rune into an "xn--..." A-label (RFC 3492).
func punycodeEncode(input []rune) (string, error) {
	if len(input) == 0 {
		return "", errInvalidPunycode
	}
	output := make([]byte, 0, len(input)*4+8)
	hasNonASCII := false
	for _, r := range input {
		if r < 0x80 {
			output = append(output, byte(r))
		} else {
			hasNonASCII = true
		}
	}
	if !hasNonASCII {
		return string(output), nil
	}

	b := len(output)
	h := b
	if b > 0 {
		output = append(output, punycodeDelimiter)
	}

	n := int64(punycodeInitialN)
	delta := int64(0)
	bias := punycodeInitialBias

	for h < len(input) {
		m := int64(math.MaxInt32)
		for _, r := range input {
			rc := int64(r)
			if rc >= n && rc < m {
				m = rc
			}
		}
		if m == int64(math.MaxInt32) {
			return "", errInvalidPunycode
		}
		delta += (m - n) * int64(h+1)
		if delta < 0 || delta > math.MaxInt32 {
			return "", errInvalidPunycode
		}
		n = m

		for _, r := range input {
			rc := int64(r)
			if rc < n {
				delta++
				if delta > math.MaxInt32 {
					return "", errInvalidPunycode
				}
			} else if rc == n {
				q := int(delta)
				for k := punycodeBase; ; k += punycodeBase {
					t := k - bias
					if t < punycodeTMin {
						t = punycodeTMin
					} else if t > punycodeTMax {
						t = punycodeTMax
					}
					if q < t {
						break
					}
					digit := t + (q-t)%(punycodeBase-t)
					output = append(output, encodePunycodeDigit(digit))
					q = (q - t) / (punycodeBase - t)
				}
				output = append(output, encodePunycodeDigit(q))
				bias = punycodeAdapt(int(delta), h+1, h == b)
				delta = 0
				h++
			}
		}
		delta++
		n++
	}

	return "xn--" + string(output), nil
}

// punycodeDecode decodes the payload after "xn--" into a Unicode string (RFC 3492).
func punycodeDecode(encoded string) (string, error) {
	if encoded == "" {
		return "", errInvalidPunycode
	}
	var output []rune
	delimIdx := strings.LastIndexByte(encoded, punycodeDelimiter)
	pos := 0
	if delimIdx >= 0 {
		for i := 0; i < delimIdx; i++ {
			if encoded[i] >= 0x80 {
				return "", errInvalidPunycode
			}
			output = append(output, rune(encoded[i]))
		}
		pos = delimIdx + 1
	}

	n := int64(punycodeInitialN)
	i := int64(0)
	bias := punycodeInitialBias

	for pos < len(encoded) {
		oldi := i
		w := int64(1)
		for k := punycodeBase; ; k += punycodeBase {
			if pos >= len(encoded) {
				return "", errInvalidPunycode
			}
			digit, ok := decodePunycodeDigit(encoded[pos])
			pos++
			if !ok {
				return "", errInvalidPunycode
			}
			i += int64(digit) * w
			if i > math.MaxInt32 {
				return "", errInvalidPunycode
			}
			t := k - bias
			if t < punycodeTMin {
				t = punycodeTMin
			} else if t > punycodeTMax {
				t = punycodeTMax
			}
			if digit < t {
				break
			}
			w *= int64(punycodeBase - t)
			if w > math.MaxInt32 {
				return "", errInvalidPunycode
			}
		}
		outLen := int64(len(output) + 1)
		bias = punycodeAdapt(int(i-oldi), int(outLen), oldi == 0)
		n += i / outLen
		if n > unicode.MaxRune || (n >= 0xD800 && n <= 0xDFFF) {
			return "", errInvalidPunycode
		}
		i %= outLen
		idx := int(i)
		output = append(output, 0)
		copy(output[idx+1:], output[idx:])
		output[idx] = rune(n)
		i++
	}
	return string(output), nil
}

// foldIDNRune normalizes IDNA label separators and fullwidth ASCII characters.
func foldIDNRune(r rune) rune {
	switch r {
	case '\u3002', '\uFF0E', '\uFF61': // 。 ． ｡
		return '.'
	}
	// Fullwidth ASCII letters, digits, hyphen, underscore (！..～ -> !..~)
	if r >= 0xFF01 && r <= 0xFF5E {
		folded := r - 0xFEE0
		if (folded >= 'A' && folded <= 'Z') ||
			(folded >= 'a' && folded <= 'z') ||
			(folded >= '0' && folded <= '9') ||
			folded == '-' || folded == '_' || folded == '.' {
			return folded
		}
	}
	return r
}

// ExtractHostCandidate strips URL scheme, credentials, path/query/fragment, port, wildcard prefix,
// and normalizes fullwidth dots and casing.
func ExtractHostCandidate(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	if idx := strings.IndexAny(s, "/?#\\"); idx >= 0 {
		s = s[:idx]
	}
	if idx := strings.LastIndexByte(s, '@'); idx >= 0 {
		s = s[idx+1:]
	}
	s = strings.Map(foldIDNRune, strings.TrimSpace(s))
	if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
		s = h
	} else if !strings.HasPrefix(s, "[") {
		if colonIdx := strings.LastIndexByte(s, ':'); colonIdx > 0 && !strings.Contains(s[:colonIdx], ":") {
			portPart := s[colonIdx+1:]
			allDigits := len(portPart) > 0
			for i := 0; i < len(portPart); i++ {
				if portPart[i] < '0' || portPart[i] > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				s = s[:colonIdx]
			}
		}
	}
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "*.")
	s = strings.Trim(s, ".")
	return strings.ToLower(strings.TrimSpace(s))
}

func isValidIDNLabelRune(r rune) bool {
	if r < 0x80 {
		return (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_'
	}
	if r == unicode.ReplacementChar || !utf8.ValidRune(r) {
		return false
	}
	if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.IsPunct(r) {
		return false
	}
	return true
}

// ChineseHanziPunycodeRegex matches wire-level RFC 3492 Punycode A-labels whose lowest non-ASCII
// code point is within CJK Unified Ideographs (U+4E00..U+9FFF). Because RFC 3492 encodes the first
// code point delta with initial bias 72 (t0=1, t1=1, t2=26), delta >= 19840 guarantees the 3rd digit
// after "xn--" (or after the ASCII prefix delimiter "-") is in [q-z0-9], whereas Latin/Cyrillic/Greek/Arabic
// diacritic labels produce [a-o] and never false-match.
const ChineseHanziPunycodeRegex = `(^|\.)xn--([a-z0-9_]+-)*[b-z0-9]{2}[q-z0-9][a-z0-9]*`

// ContainsChineseHanzi reports whether a domain (in Unicode or Punycode wire format) contains any Chinese Hanzi character.
func ContainsChineseHanzi(raw string) bool {
	if raw == "" {
		return false
	}
	hasNonASCII := false
	for i := 0; i < len(raw); i++ {
		if raw[i] >= 0x80 {
			hasNonASCII = true
			break
		}
	}
	if !hasNonASCII && !strings.Contains(strings.ToLower(raw), "xn--") {
		return false
	}
	uni := DomainToUnicode(raw)
	for _, r := range uni {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

// NormalizeIDNDomain validates a domain or IDN (such as "新华网.com" or "xn--xkrr14bows.com").
// It returns:
//   - display: normalized lowercase string preserving human-readable Unicode if typed as Unicode
//   - ascii: wire-format RFC 3492 Punycode ASCII hostname (e.g. "xn--xkrr14bows.com")
//   - ok: true if valid
func NormalizeIDNDomain(raw string, allowSingleLabel bool) (display string, ascii string, ok bool) {
	if !utf8.ValidString(raw) {
		return "", "", false
	}
	cand := ExtractHostCandidate(raw)
	if cand == "" || net.ParseIP(cand) != nil {
		return "", "", false
	}
	labels := strings.Split(cand, ".")
	if !allowSingleLabel && len(labels) < 2 {
		return "", "", false
	}
	dispLabels := make([]string, 0, len(labels))
	asciiLabels := make([]string, 0, len(labels))

	for _, lbl := range labels {
		if lbl == "" {
			return "", "", false
		}
		hasNonASCII := false
		runes := make([]rune, 0, len(lbl))
		for _, r := range lbl {
			if !isValidIDNLabelRune(r) {
				return "", "", false
			}
			if r >= 0x80 {
				hasNonASCII = true
			}
			runes = append(runes, r)
		}
		if strings.HasPrefix(lbl, "-") || strings.HasSuffix(lbl, "-") {
			return "", "", false
		}
		var aLbl string
		if hasNonASCII {
			if strings.HasPrefix(lbl, "xn--") {
				return "", "", false
			}
			enc, err := punycodeEncode(runes)
			if err != nil {
				return "", "", false
			}
			aLbl = enc
		} else {
			if strings.HasPrefix(lbl, "xn--") {
				if len(lbl) <= 4 {
					return "", "", false
				}
				if _, err := punycodeDecode(lbl[4:]); err != nil {
					return "", "", false
				}
			}
			aLbl = lbl
		}
		if len(aLbl) == 0 || len(aLbl) > 63 {
			return "", "", false
		}
		dispLabels = append(dispLabels, lbl)
		asciiLabels = append(asciiLabels, aLbl)
	}

	asciiOut := strings.Join(asciiLabels, ".")
	if len(asciiOut) == 0 || len(asciiOut) > 253 {
		return "", "", false
	}
	return strings.Join(dispLabels, "."), asciiOut, true
}

// CanonicalHostFast returns lowercase wire-level ASCII Punycode for hostnames with a zero-allocation fast path
// when raw is already clean lowercase ASCII.
func CanonicalHostFast(raw string) string {
	if raw == "" {
		return ""
	}
	cleanASCII := true
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
			cleanASCII = false
			break
		}
	}
	if cleanASCII && raw[0] != '.' && raw[len(raw)-1] != '.' {
		return raw
	}
	if a := DomainToASCII(raw); a != "" {
		return a
	}
	return strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
}

// DomainToASCII converts any valid ASCII or Unicode domain (single- or multi-label) to lowercase Punycode ASCII.
// Returns "" if raw is not a valid domain.
func DomainToASCII(raw string) string {
	_, ascii, ok := NormalizeIDNDomain(raw, true)
	if !ok {
		return ""
	}
	return ascii
}

// DomainToUnicode converts any Punycode A-labels ("xn--...") back to Unicode for display.
func DomainToUnicode(raw string) string {
	cand := ExtractHostCandidate(raw)
	if cand == "" {
		return ""
	}
	labels := strings.Split(cand, ".")
	for i, lbl := range labels {
		if strings.HasPrefix(lbl, "xn--") && len(lbl) > 4 {
			if dec, err := punycodeDecode(lbl[4:]); err == nil && dec != "" {
				labels[i] = dec
			}
		}
	}
	return strings.Join(labels, ".")
}

// ToASCIIDomainSlice converts a slice of domain strings into deduplicated wire-level ASCII Punycode domains.
func ToASCIIDomainSlice(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		a := DomainToASCII(item)
		if a == "" {
			a = strings.ToLower(strings.TrimSpace(item))
		}
		if a != "" && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

// ExpandKeywordForWire returns the keyword itself plus its Punycode label body if the keyword contains non-ASCII runes.
// For example, "新华网" -> ["新华网", "xn--xkrr14bows"], allowing DOMAIN-KEYWORD rules written in Chinese
// to match wire-level Punycode hostnames whose label equals that Chinese word.
func ExpandKeywordForWire(kw string) []string {
	k := strings.ToLower(strings.TrimSpace(kw))
	if k == "" {
		return nil
	}
	out := []string{k}
	if a := DomainToASCII(k); a != "" && a != k {
		out = append(out, a)
	}
	return out
}

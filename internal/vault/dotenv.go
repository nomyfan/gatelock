package vault

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/joho/godotenv"
)

var (
	// ErrInvalidDotenv is returned when a .env file cannot be parsed. It never
	// repeats raw content from the file, which may hold secrets.
	ErrInvalidDotenv = errors.New("invalid .env syntax")
	// ErrCannotStrip is returned when removing keys from a .env file would
	// leave the remaining entries invalid or changed (for example, because a
	// remaining value expands a removed variable or shares a line with it).
	ErrCannotStrip = errors.New("cannot safely remove imported keys from this .env file automatically")
)

// DotenvEntry is one variable parsed from a .env file.
type DotenvEntry struct {
	Key   string
	Value string
}

// ReadEnvFile reads and parses a .env file on disk. Parse errors never
// include raw file contents.
func ReadEnvFile(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("env file %s: %w", path, err)
	}
	values, err := godotenv.UnmarshalBytes(data)
	if err != nil {
		return nil, fmt.Errorf("env file %s: %w", path, ErrInvalidDotenv)
	}
	for key := range values {
		if !keyPattern.MatchString(key) {
			return nil, fmt.Errorf("env file %s: %w", path, ErrInvalidKey)
		}
	}
	return values, nil
}

// ParseDotenv parses a .env file, returning its entries in the order their
// keys first appear, with each key's final value as godotenv reads it.
func ParseDotenv(data []byte) ([]DotenvEntry, error) {
	values, err := godotenv.UnmarshalBytes(data)
	if err != nil {
		return nil, ErrInvalidDotenv
	}
	for key := range values {
		if !keyPattern.MatchString(key) {
			return nil, ErrInvalidKey
		}
	}
	seen := make(map[string]bool, len(values))
	entries := make([]DotenvEntry, 0, len(values))
	for _, span := range scanDotenv(data) {
		if span.key == "" || seen[span.key] {
			continue
		}
		if val, ok := values[span.key]; ok {
			seen[span.key] = true
			entries = append(entries, DotenvEntry{Key: span.key, Value: val})
		}
	}
	// Any key godotenv parsed that our line scanner missed, sorted.
	for _, key := range slices.Sorted(maps.Keys(values)) {
		if !seen[key] {
			entries = append(entries, DotenvEntry{Key: key, Value: values[key]})
		}
	}
	return entries, nil
}

var secretTokens = map[string]bool{
	"KEY":          true,
	"SECRET":       true,
	"SECRETS":      true,
	"TOKEN":        true,
	"TOKENS":       true,
	"PASSWORD":     true,
	"PASSWD":       true,
	"PASS":         true,
	"PWD":          true,
	"AUTH":         true,
	"CREDENTIAL":   true,
	"CREDENTIALS":  true,
	"PRIVATE":      true,
	"DSN":          true,
	"JWT":          true,
	"SIGNING":      true,
	"HMAC":         true,
	"SALT":         true,
	"COOKIE":       true,
	"PAT":          true,
	"APIKEY":       true,
	"ACCESSKEY":    true,
	"CLIENTSECRET": true,
	"WEBHOOK":      true,
	"BEARER":       true,
	"CERT":         true,
	"CERTIFICATE":  true,
}

// LikelySecret reports whether key or value looks like a credential rather
// than plain configuration. Used only to pre-select rows in the import UI.
func LikelySecret(key, value string) bool {
	upper := strings.ToUpper(key)
	for _, part := range strings.Split(upper, "_") {
		if secretTokens[part] {
			return true
		}
	}
	if strings.Contains(upper, "CONNECTION_STRING") || strings.Contains(upper, "CONN_STR") || strings.Contains(upper, "CONNSTR") {
		return true
	}
	if strings.Contains(value, "-----BEGIN ") {
		return true
	}
	if strings.Contains(value, "://") {
		if u, err := url.Parse(strings.TrimSpace(value)); err == nil && u.User != nil {
			if _, ok := u.User.Password(); ok {
				return true
			}
		}
	}
	return false
}

// StripDotenvKeys returns data with assignments whose keys are in remove
// dropped, keeping untouched entries, comments, blank lines and line endings
// intact. It re-parses the result and returns ErrCannotStrip unless every
// removed key is gone and every remaining key keeps its exact original value.
func StripDotenvKeys(data []byte, remove map[string]bool) ([]byte, error) {
	before, err := godotenv.UnmarshalBytes(data)
	if err != nil {
		return nil, ErrInvalidDotenv
	}
	var out bytes.Buffer
	out.Grow(len(data))
	for _, span := range scanDotenv(data) {
		if span.ambiguous {
			return nil, ErrCannotStrip
		}
		if span.key != "" && remove[span.key] {
			continue
		}
		out.Write(data[span.start:span.end])
	}
	stripped := out.Bytes()
	after, err := godotenv.UnmarshalBytes(stripped)
	if err != nil {
		return nil, ErrCannotStrip
	}
	expected := 0
	for k, v := range before {
		if remove[k] {
			if _, exists := after[k]; exists {
				return nil, ErrCannotStrip
			}
			continue
		}
		expected++
		if afterV, ok := after[k]; !ok || afterV != v {
			return nil, ErrCannotStrip
		}
	}
	if len(after) != expected {
		return nil, ErrCannotStrip
	}
	return stripped, nil
}

type dotenvSpan struct {
	start, end int
	key        string // empty for comments and blank lines
	ambiguous  bool   // trailing non-comment text after a closing quote
}

// scanDotenv splits data into spans of either a single non-assignment line
// or one assignment (which may span several lines when quoted).
func scanDotenv(data []byte) []dotenvSpan {
	var spans []dotenvSpan
	i := 0
	for i < len(data) {
		start := i
		lineEnd := nextLineEnd(data, i)
		key, valStart := parseAssignmentHead(data[start:lineEnd])
		if key == "" {
			spans = append(spans, dotenvSpan{start: start, end: lineEnd})
			i = lineEnd
			continue
		}
		end, ambiguous := scanAssignmentEnd(data, start+valStart, lineEnd)
		spans = append(spans, dotenvSpan{start: start, end: end, key: key, ambiguous: ambiguous})
		i = end
	}
	return spans
}

func nextLineEnd(data []byte, from int) int {
	if nl := bytes.IndexByte(data[from:], '\n'); nl >= 0 {
		return from + nl + 1
	}
	return len(data)
}

// parseAssignmentHead returns the key and byte offset of the value's start
// within line, or ("", 0) if line is not an assignment.
func parseAssignmentHead(line []byte) (string, int) {
	i := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i >= len(line) || line[i] == '#' || line[i] == '\n' || line[i] == '\r' {
		return "", 0
	}
	if bytes.HasPrefix(line[i:], []byte("export")) && i+6 < len(line) && (line[i+6] == ' ' || line[i+6] == '\t') {
		i += 6
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
	}
	keyStart := i
	for i < len(line) && isKeyChar(line[i], i == keyStart) {
		i++
	}
	if i == keyStart {
		return "", 0
	}
	key := string(line[keyStart:i])
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i >= len(line) || (line[i] != '=' && line[i] != ':') {
		return "", 0
	}
	i++
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	return key, i
}

func isKeyChar(b byte, first bool) bool {
	if b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b == '_' {
		return true
	}
	return !first && b >= '0' && b <= '9'
}

// scanAssignmentEnd advances past a quoted value that may span multiple
// lines, returning the end offset (inclusive of the closing line's newline)
// and whether non-comment tokens follow the closing quote on that same line.
// Its quote termination rule matches godotenv v1.5.1's extractQuotedValue,
// which treats any quote immediately preceded by '\' as escaped.
func scanAssignmentEnd(data []byte, valStart, lineEnd int) (int, bool) {
	if valStart >= lineEnd {
		return lineEnd, false
	}
	quote := data[valStart]
	if quote != '"' && quote != '\'' {
		return lineEnd, false
	}
	for i := valStart + 1; i < len(data); i++ {
		if data[i] != quote {
			continue
		}
		if data[i-1] == '\\' {
			continue
		}
		end := nextLineEnd(data, i)
		return end, hasNonCommentTail(data[i+1 : end])
	}
	return len(data), false
}

func hasNonCommentTail(tail []byte) bool {
	for _, b := range tail {
		switch b {
		case ' ', '\t', '\r', '\n':
			continue
		case '#':
			return false
		default:
			return true
		}
	}
	return false
}

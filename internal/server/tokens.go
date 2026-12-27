package server

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
)

// Token is one line of the tokens file. The token itself is never stored.
type Token struct {
	Name string
	Hash [sha256.Size]byte
}

func (t Token) String() string { return t.Name + " " + hex.EncodeToString(t.Hash[:]) }

// NewToken generates a secret and the entry that authorises it.
func NewToken(name string) (secret string, entry Token, err error) {
	if name == "" || strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r == 0x7f }) || name[0] == '#' {
		return "", Token{}, fmt.Errorf("invalid token name %q", name)
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", Token{}, err
	}
	secret = base64.RawURLEncoding.EncodeToString(b)
	return secret, Token{name, sha256.Sum256([]byte(secret))}, nil
}

// ReadTokens parses a tokens file: "<name> <hex SHA-256>" per line. Blank
// lines and lines starting with # are ignored.
func ReadTokens(r io.Reader) ([]Token, error) {
	var tokens []Token
	names := make(map[string]bool)
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.Fields(line)
		// The errors do not quote the line, in case it holds a secret by mistake.
		if len(f) != 2 {
			return nil, fmt.Errorf("line %d: want \"<name> <hex SHA-256>\"", n)
		}
		hash, err := hex.DecodeString(f[1])
		if err != nil || len(hash) != sha256.Size {
			return nil, fmt.Errorf("line %d: invalid SHA-256", n)
		}
		if names[f[0]] {
			return nil, fmt.Errorf("line %d: duplicate name", n)
		}
		names[f[0]] = true
		tokens = append(tokens, Token{f[0], [sha256.Size]byte(hash)})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(tokens) == 0 {
		return nil, fmt.Errorf("no tokens")
	}
	return tokens, nil
}

// authenticate finds the token that matches secret, comparing with all of them.
func authenticate(tokens []Token, secret string) (Token, bool) {
	hash := sha256.Sum256([]byte(secret))
	found := -1
	for i := range tokens {
		if subtle.ConstantTimeCompare(hash[:], tokens[i].Hash[:]) == 1 {
			found = i
		}
	}
	if found < 0 {
		return Token{}, false
	}
	return tokens[found], true
}

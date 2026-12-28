package main

// A reader for the two TOML shapes lmice's vault writes: a secret's payload
// (password, totp, note, vault, name, sites) and its plain metadata (kind,
// user, domains, uses, has_totp, ask, ... and [[targets]] tables, skipped).
// Top-level keys only: strings (basic, literal, both multi-line), booleans,
// integers and arrays of strings. Anything else is an error, never a guess.

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// parseTOMLTop reads the keys before the first table. Values are string,
// bool, int64 or []string.
func parseTOMLTop(text string) (map[string]any, error) {
	out := map[string]any{}
	p := &tomlParser{s: text}
	for {
		p.skipSpaceAndComments()
		if p.eof() {
			return out, nil
		}
		if p.peek() == '[' {
			return out, nil // a table: the top-level keys are done
		}
		key, err := p.key()
		if err != nil {
			return nil, err
		}
		p.skipInline()
		if p.eof() || p.peek() != '=' {
			return nil, fmt.Errorf("line %d: %q has no =", p.line, key)
		}
		p.i++
		p.skipInline()
		v, err := p.value()
		if err != nil {
			return nil, fmt.Errorf("line %d: %s: %v", p.line, key, err)
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("line %d: %s twice", p.line, key)
		}
		out[key] = v
		p.skipInline()
		if !p.eof() && p.peek() == '#' {
			p.skipComment()
		}
		if !p.eof() && p.peek() != '\n' && p.peek() != '\r' {
			return nil, fmt.Errorf("line %d: more after the value of %s", p.line, key)
		}
	}
}

type tomlParser struct {
	s    string
	i    int
	line int
}

func (p *tomlParser) eof() bool  { return p.i >= len(p.s) }
func (p *tomlParser) peek() byte { return p.s[p.i] }

func (p *tomlParser) skipInline() {
	for !p.eof() && (p.peek() == ' ' || p.peek() == '\t') {
		p.i++
	}
}

func (p *tomlParser) skipComment() {
	for !p.eof() && p.peek() != '\n' {
		p.i++
	}
}

func (p *tomlParser) skipSpaceAndComments() {
	for !p.eof() {
		switch p.peek() {
		case ' ', '\t', '\r':
			p.i++
		case '\n':
			p.i++
			p.line++
		case '#':
			p.skipComment()
		default:
			return
		}
	}
}

func (p *tomlParser) key() (string, error) {
	if p.peek() == '"' {
		return p.basic()
	}
	if p.peek() == '\'' {
		return p.literal()
	}
	start := p.i
	for !p.eof() {
		c := p.peek()
		if c == '_' || c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			p.i++
			continue
		}
		break
	}
	if p.i == start {
		return "", fmt.Errorf("line %d: not a key", p.line)
	}
	return p.s[start:p.i], nil
}

func (p *tomlParser) value() (any, error) {
	if p.eof() {
		return nil, errors.New("no value")
	}
	switch c := p.peek(); {
	case strings.HasPrefix(p.s[p.i:], `"""`):
		return p.multiBasic()
	case strings.HasPrefix(p.s[p.i:], `'''`):
		return p.multiLiteral()
	case c == '"':
		return p.basic()
	case c == '\'':
		return p.literal()
	case c == '[':
		return p.array()
	case strings.HasPrefix(p.s[p.i:], "true"):
		p.i += 4
		return true, nil
	case strings.HasPrefix(p.s[p.i:], "false"):
		p.i += 5
		return false, nil
	case c == '-' || c == '+' || c >= '0' && c <= '9':
		start := p.i
		p.i++
		for !p.eof() && (p.peek() >= '0' && p.peek() <= '9' || p.peek() == '_') {
			p.i++
		}
		n, err := strconv.ParseInt(strings.ReplaceAll(p.s[start:p.i], "_", ""), 10, 64)
		if err != nil {
			return nil, errors.New("not a plain integer")
		}
		return n, nil
	}
	return nil, errors.New("a value of a kind this reader does not take")
}

func (p *tomlParser) array() ([]string, error) {
	p.i++ // [
	out := []string{}
	for {
		p.skipSpaceAndComments()
		if p.eof() {
			return nil, errors.New("an array without ]")
		}
		if p.peek() == ']' {
			p.i++
			return out, nil
		}
		var s string
		var err error
		switch p.peek() {
		case '"':
			s, err = p.basic()
		case '\'':
			s, err = p.literal()
		default:
			return nil, errors.New("an array of something other than strings")
		}
		if err != nil {
			return nil, err
		}
		out = append(out, s)
		p.skipSpaceAndComments()
		if !p.eof() && p.peek() == ',' {
			p.i++
		}
	}
}

func (p *tomlParser) literal() (string, error) {
	p.i++
	start := p.i
	for !p.eof() && p.peek() != '\'' {
		if p.peek() == '\n' {
			return "", errors.New("a literal string over a line end")
		}
		p.i++
	}
	if p.eof() {
		return "", errors.New("a literal string without its end")
	}
	s := p.s[start:p.i]
	p.i++
	return s, nil
}

func (p *tomlParser) multiLiteral() (string, error) {
	p.i += 3
	if strings.HasPrefix(p.s[p.i:], "\r\n") {
		p.i += 2
	} else if strings.HasPrefix(p.s[p.i:], "\n") {
		p.i++
	}
	end := strings.Index(p.s[p.i:], "'''")
	if end < 0 {
		return "", errors.New("a multi-line literal string without its end")
	}
	s := p.s[p.i : p.i+end]
	p.line += strings.Count(s, "\n")
	p.i += end + 3
	return s, nil
}

func (p *tomlParser) basic() (string, error) {
	p.i++
	var b strings.Builder
	for {
		if p.eof() {
			return "", errors.New("a string without its end")
		}
		c := p.peek()
		switch {
		case c == '"':
			p.i++
			return b.String(), nil
		case c == '\n':
			return "", errors.New("a string over a line end")
		case c == '\\':
			if err := p.escape(&b); err != nil {
				return "", err
			}
		default:
			r, size := utf8.DecodeRuneInString(p.s[p.i:])
			b.WriteRune(r)
			p.i += size
		}
	}
}

func (p *tomlParser) multiBasic() (string, error) {
	p.i += 3
	if strings.HasPrefix(p.s[p.i:], "\r\n") {
		p.i += 2
	} else if strings.HasPrefix(p.s[p.i:], "\n") {
		p.i++
	}
	var b strings.Builder
	for {
		if p.eof() {
			return "", errors.New("a multi-line string without its end")
		}
		if strings.HasPrefix(p.s[p.i:], `"""`) {
			// Up to two quotes may sit right before the closing three.
			extra := 0
			for extra < 2 && strings.HasPrefix(p.s[p.i+3+extra:], `"`) {
				extra++
			}
			b.WriteString(strings.Repeat(`"`, extra))
			p.i += 3 + extra
			return b.String(), nil
		}
		c := p.peek()
		if c == '\\' {
			// A backslash at a line's end joins the next non-blank text.
			rest := strings.TrimLeft(p.s[p.i+1:], " \t")
			if strings.HasPrefix(rest, "\n") || strings.HasPrefix(rest, "\r\n") {
				p.i = len(p.s) - len(rest)
				for !p.eof() && strings.ContainsRune(" \t\r\n", rune(p.peek())) {
					if p.peek() == '\n' {
						p.line++
					}
					p.i++
				}
				continue
			}
			if err := p.escape(&b); err != nil {
				return "", err
			}
			continue
		}
		if c == '\n' {
			p.line++
		}
		r, size := utf8.DecodeRuneInString(p.s[p.i:])
		b.WriteRune(r)
		p.i += size
	}
}

func (p *tomlParser) escape(b *strings.Builder) error {
	if p.i+1 >= len(p.s) {
		return errors.New("a backslash at the end")
	}
	c := p.s[p.i+1]
	p.i += 2
	switch c {
	case 'b':
		b.WriteByte('\b')
	case 't':
		b.WriteByte('\t')
	case 'n':
		b.WriteByte('\n')
	case 'f':
		b.WriteByte('\f')
	case 'r':
		b.WriteByte('\r')
	case 'e':
		b.WriteByte(0x1b)
	case '"':
		b.WriteByte('"')
	case '\\':
		b.WriteByte('\\')
	case 'u', 'U':
		n := 4
		if c == 'U' {
			n = 8
		}
		if p.i+n > len(p.s) {
			return errors.New("a short unicode escape")
		}
		v, err := strconv.ParseUint(p.s[p.i:p.i+n], 16, 32)
		if err != nil || !utf8.ValidRune(rune(v)) {
			return errors.New("a bad unicode escape")
		}
		b.WriteRune(rune(v))
		p.i += n
	default:
		return fmt.Errorf("the escape \\%c", c)
	}
	return nil
}

package rust

import "strings"

// maxV0Depth bounds the recursion on a crafted symbol name.
const maxV0Depth = 500

// v0Crates returns the crates a v0 mangled name, without its _R prefix, names:
// the root of every path in it, including those of impl types, generic
// arguments and the instantiating crate. Crates read before a syntax error are
// kept. A backref repeats text already read, so it is skipped.
//
//	symbol = [encoding-version] path [instantiating-crate-path] [vendor-suffix]
//	path   = C ident | M impl type | X impl type path | Y type path
//	       | N namespace path ident | I path {generic-arg} E | backref
//
// See https://doc.rust-lang.org/rustc/symbol-mangling/v0.html.
func v0Crates(s string) []string {
	p := v0Parser{rest: strings.TrimLeft(s, "0123456789")}
	if p.path() {
		p.path()
	}
	return p.crates
}

// v0Parser consumes a v0 mangled name from rest and collects its crate roots.
// Its methods report whether the text matched the grammar.
type v0Parser struct {
	rest   string
	depth  int
	crates []string
}

func (p *v0Parser) path() bool {
	if !p.enter() {
		return false
	}
	defer p.leave()
	switch p.next() {
	case 'C':
		return p.crateRoot()
	case 'M':
		return p.implPath() && p.typ()
	case 'X':
		return p.implPath() && p.typ() && p.path()
	case 'Y':
		return p.typ() && p.path()
	case 'N':
		return isLetter(p.next()) && p.path() && p.identifier()
	case 'I':
		return p.path() && p.list(p.genericArg)
	case 'B':
		return p.base62()
	}
	return false
}

func (p *v0Parser) implPath() bool {
	return p.disambiguator() && p.path()
}

func (p *v0Parser) crateRoot() bool {
	if !p.disambiguator() {
		return false
	}
	if strings.HasPrefix(p.rest, "u") {
		return p.name()
	}
	crate, rest, ok := v0Identifier(p.rest)
	if !ok || crate == "" {
		return false
	}
	p.rest = rest
	p.crates = append(p.crates, crate)
	return true
}

func (p *v0Parser) genericArg() bool {
	switch {
	case p.eat('L'):
		return p.base62()
	case p.eat('K'):
		return p.constant()
	}
	return p.typ()
}

func (p *v0Parser) typ() bool {
	if !p.enter() {
		return false
	}
	defer p.leave()
	if p.basicType() {
		return true
	}
	switch {
	case p.eat('A'):
		return p.typ() && p.constant()
	case p.eat('S'), p.eat('P'), p.eat('O'):
		return p.typ()
	case p.eat('R'), p.eat('Q'):
		return p.optional('L', p.base62) && p.typ()
	case p.eat('T'):
		return p.list(p.typ)
	case p.eat('F'):
		return p.fnSig()
	case p.eat('D'):
		return p.optional('G', p.base62) && p.list(p.dynTrait) && p.eat('L') && p.base62()
	case p.eat('W'):
		return p.typ() && p.pattern()
	}
	return p.path()
}

func (p *v0Parser) basicType() bool {
	if p.rest == "" || p.rest[0] < 'a' || p.rest[0] > 'z' {
		return false
	}
	p.next()
	return true
}

func (p *v0Parser) fnSig() bool {
	if !p.optional('G', p.base62) {
		return false
	}
	p.eat('U')
	return p.optional('K', p.abi) && p.list(p.typ) && p.typ()
}

func (p *v0Parser) abi() bool {
	return p.eat('C') || p.name()
}

func (p *v0Parser) dynTrait() bool {
	if !p.path() {
		return false
	}
	for p.eat('p') {
		if !p.name() || !p.genericArg() {
			return false
		}
	}
	return true
}

func (p *v0Parser) pattern() bool {
	if !p.enter() {
		return false
	}
	defer p.leave()
	switch p.next() {
	case 'R':
		start := p.constant()
		return start && p.constant()
	case 'O':
		return p.list(p.pattern)
	case 'N':
		return true
	}
	return false
}

func (p *v0Parser) constant() bool {
	if !p.enter() {
		return false
	}
	defer p.leave()
	switch tag := p.next(); tag {
	case 'p':
		return true
	case 'B':
		return p.base62()
	case 'R', 'Q':
		return p.constant()
	case 'A', 'T':
		return p.list(p.constant)
	case 'V':
		return p.path() && p.constFields()
	default:
		return 'a' <= tag && tag <= 'z' && p.constData()
	}
}

func (p *v0Parser) constFields() bool {
	switch p.next() {
	case 'U':
		return true
	case 'T':
		return p.list(p.constant)
	case 'S':
		return p.list(func() bool { return p.identifier() && p.constant() })
	}
	return false
}

func (p *v0Parser) constData() bool {
	p.eat('n')
	return p.terminated("0123456789abcdef")
}

func (p *v0Parser) identifier() bool {
	return p.disambiguator() && p.name()
}

func (p *v0Parser) name() bool {
	p.eat('u')
	_, rest, ok := v0Identifier(p.rest)
	if ok {
		p.rest = rest
	}
	return ok
}

func (p *v0Parser) disambiguator() bool {
	return p.optional('s', p.base62)
}

func (p *v0Parser) base62() bool {
	return p.terminated(base62Chars)
}

// terminated consumes characters of charset up to and including a _.
func (p *v0Parser) terminated(charset string) bool {
	digits, rest, ok := strings.Cut(p.rest, "_")
	if !ok || strings.Trim(digits, charset) != "" {
		return false
	}
	p.rest = rest
	return true
}

// list consumes items up to and including an E.
func (p *v0Parser) list(item func() bool) bool {
	for !p.eat('E') {
		if !item() {
			return false
		}
	}
	return true
}

func (p *v0Parser) optional(tag byte, parse func() bool) bool {
	return !p.eat(tag) || parse()
}

func (p *v0Parser) eat(tag byte) bool {
	if p.rest == "" || p.rest[0] != tag {
		return false
	}
	p.rest = p.rest[1:]
	return true
}

func (p *v0Parser) next() byte {
	if p.rest == "" {
		return 0
	}
	b := p.rest[0]
	p.rest = p.rest[1:]
	return b
}

func (p *v0Parser) enter() bool {
	if p.depth == maxV0Depth {
		return false
	}
	p.depth++
	return true
}

func (p *v0Parser) leave() {
	p.depth--
}

// v0Identifier splits <len>[_]<bytes> off s. The _ separator is present
// exactly when the bytes start with a digit or an underscore. The length is 0
// for an unnamed item such as a closure.
func v0Identifier(s string) (string, string, bool) {
	if rest, ok := strings.CutPrefix(s, "0"); ok {
		return "", rest, true
	}
	n, rest, ok := splitLength(s)
	if !ok {
		return "", "", false
	}
	if r, sep := strings.CutPrefix(rest, "_"); sep {
		if r == "" || (r[0] != '_' && !isDigit(r[0])) {
			return "", "", false
		}
		rest = r
	}
	if n > len(rest) || !isIdent(rest[:n]) {
		return "", "", false
	}
	return rest[:n], rest[n:], true
}

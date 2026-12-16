// Package rust statically inspects Rust ELF binaries for FIPS validation.
package rust

import (
	"bytes"
	"cmp"
	"compress/zlib"
	"debug/elf"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// auditableSection holds cargo-auditable's zlib-compressed JSON crate list.
const auditableSection = ".dep-v0"

// Bounds for the untrusted .dep-v0 section. Real manifests are a few KB; both
// caps are deliberately generous while keeping a crafted section from forcing a
// large read. The section is read through a bounded stream, so its declared size
// is never trusted to allocate.
const (
	maxCompressed   = 8 << 20 // 8 MiB on the raw section fed to the decompressor
	maxDecompressed = 8 << 20 // 8 MiB on the decompressed manifest
)

// commentScanLimit bounds the .comment read for the rustc producer marker.
// .comment holds NUL-separated compiler version strings and is tiny in practice;
// the marker sits at the start, so a bounded prefix does not miss a real Rust
// binary while a crafted large section is capped rather than read whole.
const commentScanLimit = 64 << 10 // 64 KiB

// Package is one crate from the cargo-auditable manifest.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Kind is "runtime" (the default when empty), "build", or "development".
	Kind string `json:"kind"`
}

// Sbom is the cargo-auditable dependency manifest.
type Sbom struct {
	Packages []Package `json:"packages"`
}

// IsRustExecutable reports whether the ELF was produced by rustc. It is a
// best-effort producer heuristic, not an adversarial boundary: a stripped or
// crafted binary can defeat it and fall to the regular-executable arm.
func IsRustExecutable(f *elf.File) bool {
	if f.Section(auditableSection) != nil {
		return true
	}
	if sect := f.Section(".comment"); sect != nil {
		return commentHasRustc(sect.Open())
	}
	return false
}

// commentHasRustc reports whether the rustc producer marker appears in the
// bounded prefix of a .comment section, so a crafted large section is not read
// whole.
func commentHasRustc(r io.Reader) bool {
	data, err := io.ReadAll(io.LimitReader(r, commentScanLimit))
	return err == nil && bytes.Contains(data, []byte("rustc"))
}

// ReadAuditable returns the cargo-auditable manifest, or nil if absent.
func ReadAuditable(f *elf.File) (*Sbom, error) {
	sect := f.Section(auditableSection)
	if sect == nil {
		return nil, nil
	}
	return readAuditableSection(sect.Size, sect.Open())
}

// readAuditableSection reads a .dep-v0 section through a bounded stream. The
// declared size is checked first, then the stream itself is capped, so a crafted
// section header cannot force an allocation of its declared size before the
// decompression bound applies.
func readAuditableSection(size uint64, r io.Reader) (*Sbom, error) {
	if size > maxCompressed {
		return nil, fmt.Errorf("cargo-auditable section is %d bytes, over the %d limit", size, maxCompressed)
	}
	return parseAuditableStream(io.LimitReader(r, maxCompressed))
}

// ParseAuditable decodes the zlib-JSON of a cargo-auditable section.
func ParseAuditable(compressed []byte) (*Sbom, error) {
	return parseAuditableStream(bytes.NewReader(compressed))
}

// parseAuditableStream decodes zlib-JSON from a reader, bounding the decompressed
// output so a small compressed stream cannot inflate without limit.
func parseAuditableStream(r io.Reader) (*Sbom, error) {
	zr, err := zlib.NewReader(r)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	decompressed, err := io.ReadAll(io.LimitReader(zr, maxDecompressed+1))
	if err != nil {
		return nil, err
	}
	if len(decompressed) > maxDecompressed {
		return nil, fmt.Errorf("cargo-auditable manifest exceeds the %d byte limit", maxDecompressed)
	}
	var sbom Sbom
	if err := json.Unmarshal(decompressed, &sbom); err != nil {
		return nil, err
	}
	return &sbom, nil
}

// nativeSourceCrates link runtime crypto but appear as build deps, so kind is ignored.
var nativeSourceCrates = map[string]struct{}{
	"openssl-src": {}, "aws-lc-sys": {}, "aws-lc-fips-sys": {}, "boring-sys": {},
}

// backendFamilies maps a symbol backend to same-provider crate names. A symbol
// backend is dropped when the manifest already names a crate in its family.
var backendFamilies = map[string][]string{
	"aws-lc":          {"aws-lc-rs", "aws-lc-sys", "aws-lc-fips-sys"},
	"boringssl":       {"boring", "boring-sys"},
	"bundled-openssl": {"openssl-src"},
	"ring":            {"ring"},
}

// candidateSource records how a crypto candidate was detected.
const (
	SourceManifest = "manifest" // named in the cargo-auditable crate list, carries a version
	SourceSymbol   = "symbol"   // inferred from a defined ELF symbol, no version
)

// Candidate is a bundled crypto provider detected in a binary, with the version
// and evidence source used to attest it. Version is empty for symbol backends.
type Candidate struct {
	Name    string
	Version string
	Source  string
}

// wrapperBackends folds a wrapper crate into the backend that carries the
// provider identity when both are present. aws-lc-rs built with features=["fips"]
// pulls aws-lc-fips-sys; the fips backend is the authoritative FIPS provider and
// carries the version, so the ambiguous wrapper is dropped in its favor. A
// wrapper seen without its fips backend stays a candidate and must be attested.
var wrapperBackends = map[string]string{
	"aws-lc-rs": "aws-lc-fips-sys",
}

// CryptoModuleCandidates names the bundled crypto providers a binary carries, as
// candidates the certified-module path can attest. Manifest crates win over the
// coarser symbol backends, and a wrapper crate folds into its FIPS backend. The
// crates named by Rust symbols are used only when there is no manifest.
func CryptoModuleCandidates(sbom *Sbom, denied map[string]struct{}, syms Symbols) []Candidate {
	crates := sbom.LinkedCrypto(denied)
	if sbom == nil {
		crates = symbolCrypto(syms.Crates, denied)
	}
	out := slices.Clone(crates)
	for _, backend := range syms.Backends {
		if !familyNamed(backendFamilies[backend], crates) {
			out = append(out, Candidate{Name: backend, Source: SourceSymbol})
		}
	}
	out = collapseWrappers(out)
	slices.SortFunc(out, func(a, b Candidate) int {
		return cmp.Or(
			cmp.Compare(a.Name, b.Name),
			cmp.Compare(a.Version, b.Version),
			cmp.Compare(a.Source, b.Source),
		)
	})
	return slices.Compact(out)
}

// collapseWrappers drops a wrapper crate when its FIPS backend is also present,
// so the combined evidence maps to a single provider identity.
func collapseWrappers(candidates []Candidate) []Candidate {
	present := make(map[string]struct{}, len(candidates))
	for _, c := range candidates {
		present[c.Name] = struct{}{}
	}
	return slices.DeleteFunc(candidates, func(c Candidate) bool {
		backend, ok := wrapperBackends[c.Name]
		if !ok {
			return false
		}
		_, hasBackend := present[backend]
		return hasBackend
	})
}

// familyNamed reports whether any candidate names a crate in the family, so a
// coarse symbol backend is dropped when the manifest already names its provider.
func familyNamed(family []string, candidates []Candidate) bool {
	return slices.ContainsFunc(candidates, func(c Candidate) bool {
		return slices.Contains(family, c.Name)
	})
}

// LinkedCrypto returns denied crypto crates linked in, with their manifest
// versions. Build and dev deps are ignored except for native-source crates,
// which still link runtime crypto.
func (s *Sbom) LinkedCrypto(denied map[string]struct{}) []Candidate {
	if s == nil {
		return nil
	}
	var found []Candidate
	for _, p := range s.Packages {
		_, native := nativeSourceCrates[p.Name]
		if !native && p.Kind != "" && p.Kind != "runtime" {
			continue
		}
		if _, bad := denied[p.Name]; bad {
			found = append(found, Candidate{Name: p.Name, Version: p.Version, Source: SourceManifest})
		}
	}
	return found
}

// cryptoBackends maps a defined-symbol prefix to the backend it names. ring is
// first so ring's own OPENSSL_ symbols attribute to ring rather than a bundled OpenSSL.
var cryptoBackends = []struct {
	prefix  string
	backend string
}{
	{"ring_core_", "ring"},
	{"GFp_", "ring"}, // ring 0.16-era
	{"BORINGSSL_", "boringssl"},
	{"aws_lc_", "aws-lc"},
	{"AWSLC_", "aws-lc"},
	{"OPENSSL_", "bundled-openssl"},
}

// cryptoBackendForSymbol returns the backend a symbol name identifies, if any.
func cryptoBackendForSymbol(name string) (string, bool) {
	for _, c := range cryptoBackends {
		if strings.HasPrefix(name, c.prefix) {
			return c.backend, true
		}
	}
	return "", false
}

// Symbols is the crypto evidence in a binary's defined ELF symbols.
type Symbols struct {
	// Backends are the bundled crypto backends named by symbol prefixes.
	Backends []string
	// Crates are the crates named by Rust symbols, as rustc spells crate names.
	Crates []string
	// Symtab reports whether .symtab named Rust crates. .dynsym holds only a
	// binary's exports, so crates read from it alone do not show what it carries.
	Symtab bool
}

// ReadSymbols reads the defined symbols of .symtab and .dynsym. Undefined
// imports (system libcrypto) are skipped.
func ReadSymbols(f *elf.File) Symbols {
	symtab, _ := f.Symbols()
	dynsym, _ := f.DynamicSymbols()
	return readSymbols(symtab, dynsym)
}

func readSymbols(symtab, dynsym []elf.Symbol) Symbols {
	all := slices.Concat(symtab, dynsym)
	backends := definedCryptoBackends(all)
	slices.Sort(backends)
	crates := definedCrates(all)
	slices.Sort(crates)
	return Symbols{
		Backends: slices.Compact(backends),
		Crates:   slices.Compact(crates),
		Symtab:   len(definedCrates(symtab)) > 0,
	}
}

// definedCrates returns the crates named by defined Rust symbols, dups kept.
func definedCrates(syms []elf.Symbol) []string {
	var found []string
	for i := range syms {
		if syms[i].Section != elf.SHN_UNDEF {
			found = append(found, symbolCrates(syms[i].Name)...)
		}
	}
	return found
}

// libNames maps a denied package to its crate name where that is not the
// package name with dashes as underscores.
var libNames = map[string]string{
	"md-5": "md5",
}

// crateName returns the name rustc uses for a package's library crate.
func crateName(pkg string) string {
	if lib, ok := libNames[pkg]; ok {
		return lib
	}
	return strings.ReplaceAll(pkg, "-", "_")
}

// symbolCrypto returns the denied packages whose crates Rust symbols name.
func symbolCrypto(crates []string, denied map[string]struct{}) []Candidate {
	var found []Candidate
	for pkg := range denied {
		if slices.Contains(crates, crateName(pkg)) {
			found = append(found, Candidate{Name: pkg, Source: SourceSymbol})
		}
	}
	return found
}

// symbolCrates returns the crates a Rust symbol names: the root of the
// outermost path of a v0 symbol, or the crate and the crates of any impl or
// generic types in a legacy one.
func symbolCrates(name string) []string {
	if rest, ok := strings.CutPrefix(name, "_R"); ok {
		if crate, ok := v0Crate(rest); ok {
			return []string{crate}
		}
		return nil
	}
	if rest, ok := strings.CutPrefix(name, "_ZN"); ok {
		return legacyCrates(rest)
	}
	return nil
}

// v0Crate follows the outermost path of a v0 mangled name to its crate root:
//
//	_R [encoding-version] { N<namespace> | I | (M|X) [s<base62>_] } C [s<base62>_] <len>[_]<crate>
func v0Crate(s string) (string, bool) {
	s = strings.TrimLeft(s, "0123456789")
	for s != "" {
		var ok bool
		switch s[0] {
		case 'N':
			if len(s) < 2 || !isLetter(s[1]) {
				return "", false
			}
			s = s[2:]
		case 'I':
			s = s[1:]
		case 'M', 'X':
			if s, ok = skipDisambiguator(s[1:]); !ok {
				return "", false
			}
		case 'C':
			if s, ok = skipDisambiguator(s[1:]); !ok {
				return "", false
			}
			return v0Identifier(s)
		default:
			return "", false
		}
	}
	return "", false
}

// skipDisambiguator drops a leading v0 disambiguator, s<base62>_.
func skipDisambiguator(s string) (string, bool) {
	rest, ok := strings.CutPrefix(s, "s")
	if !ok {
		return s, true
	}
	i := strings.IndexByte(rest, '_')
	if i < 0 || strings.Trim(rest[:i], base62Chars) != "" {
		return "", false
	}
	return rest[i+1:], true
}

// v0Identifier decodes <len>[_]<bytes>. The _ separator is present exactly
// when the bytes start with a digit or an underscore.
func v0Identifier(s string) (string, bool) {
	n, rest, ok := splitLength(s)
	if !ok {
		return "", false
	}
	if r, sep := strings.CutPrefix(rest, "_"); sep {
		if r == "" || (r[0] != '_' && !isDigit(r[0])) {
			return "", false
		}
		rest = r
	}
	if n > len(rest) || !isIdent(rest[:n]) {
		return "", false
	}
	return rest[:n], true
}

// legacyCrates returns the crates a legacy Rust symbol names,
// _ZN {<len><bytes>} 17h<16 hex>E: its first segment when that is a plain
// crate name, and the crate of each path inside an impl or generic type,
// such as sha2 and digest in _$LT$sha2..Sha256$u20$as$u20$digest..Digest$GT$.
// The hash segment tells it from a C++ name.
func legacyCrates(s string) []string {
	var segments []string
	for !strings.HasPrefix(s, "E") {
		n, rest, ok := splitLength(s)
		if !ok || n > len(rest) {
			return nil
		}
		segments = append(segments, rest[:n])
		s = rest[n:]
	}
	if (s != "E" && !strings.HasPrefix(s, "E.")) || len(segments) < 2 || !isLegacyHash(segments[len(segments)-1]) {
		return nil
	}
	var crates []string
	if isIdent(segments[0]) {
		crates = append(crates, segments[0])
	}
	for _, seg := range segments[:len(segments)-1] {
		crates = append(crates, legacyTypeCrates(seg)...)
	}
	return crates
}

// legacyTypeDelims are the escapes that end one path and may start another
// in a legacy segment's type text.
var legacyTypeDelims = strings.NewReplacer(
	"$LT$", " ", "$GT$", " ", "$u20$", " ", "$C$", " ", "$RF$", " ", "$BP$", " ",
	"$u5b$", " ", "$u5d$", " ", "$LP$", " ", "$RP$", " ", "$u3b$", " ",
)

// legacyTypeCrates returns the first segment of each crate-qualified path,
// crate..item, in a legacy segment.
func legacyTypeCrates(seg string) []string {
	var crates []string
	for _, word := range strings.Fields(legacyTypeDelims.Replace(seg)) {
		if crate, _, ok := strings.Cut(word, ".."); ok && isIdent(crate) {
			crates = append(crates, crate)
		}
	}
	return crates
}

// splitLength splits a positive decimal length with no leading zero off s.
func splitLength(s string) (int, string, bool) {
	digits := len(s) - len(strings.TrimLeft(s, "0123456789"))
	if digits == 0 || s[0] == '0' {
		return 0, "", false
	}
	n, err := strconv.Atoi(s[:digits])
	if err != nil {
		return 0, "", false
	}
	return n, s[digits:], true
}

const (
	base62Chars = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	identChars  = "_" + base62Chars
)

func isIdent(s string) bool {
	return s != "" && strings.Trim(s, identChars) == ""
}

func isDigit(b byte) bool {
	return '0' <= b && b <= '9'
}

func isLetter(b byte) bool {
	return ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z')
}

func isLegacyHash(seg string) bool {
	return len(seg) == 17 && seg[0] == 'h' && strings.Trim(seg[1:], "0123456789abcdef") == ""
}

// definedCryptoBackends returns backends named by defined symbols, dups kept.
func definedCryptoBackends(syms []elf.Symbol) []string {
	var found []string
	for i := range syms {
		if syms[i].Section == elf.SHN_UNDEF {
			continue
		}
		if backend, ok := cryptoBackendForSymbol(syms[i].Name); ok {
			found = append(found, backend)
		}
	}
	return found
}

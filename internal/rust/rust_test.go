package rust

import (
	"bytes"
	"compress/zlib"
	"debug/elf"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCryptoBackendForSymbol(t *testing.T) {
	tests := []struct {
		name        string
		symbol      string
		wantBackend string
		wantOK      bool
	}{
		{"modern ring", "ring_core_0_17_14__x25519_public_from_private", "ring", true},
		{"ring openssl-derived symbol attributes to ring", "ring_core_0_17_14__OPENSSL_cpuid_setup", "ring", true},
		{"legacy ring", "GFp_x25519_public_from_private", "ring", true},
		{"vendored openssl", "OPENSSL_init_crypto", "bundled-openssl", true},
		{"boringssl", "BORINGSSL_self_test", "boringssl", true},
		{"aws-lc version prefixed", "aws_lc_0_25_0_EVP_DigestInit", "aws-lc", true},
		{"aws-lc macro prefix", "AWSLC_fips_evp_pkey_methods", "aws-lc", true},
		{"system openssl import is not a backend prefix", "EVP_DigestInit", "", false},
		{"sha256 helper is not matched (no OPENSSL_ prefix)", "SHA256_Init", "", false},
		{"ordinary symbol", "main", "", false},
		{"empty", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend, ok := cryptoBackendForSymbol(tt.symbol)
			require.Equal(t, tt.wantOK, ok)
			require.Equal(t, tt.wantBackend, backend)
		})
	}
}

func TestDefinedCryptoBackends(t *testing.T) {
	const defined = elf.SectionIndex(1) // any non-UNDEF section

	tests := []struct {
		name string
		syms []elf.Symbol
		want []string
	}{
		{
			name: "defined ring symbol is found",
			syms: []elf.Symbol{{Name: "ring_core_0_17_14__sha256", Section: defined}},
			want: []string{"ring"},
		},
		{
			name: "undefined import of the same name is ignored",
			syms: []elf.Symbol{{Name: "ring_core_0_17_14__sha256", Section: elf.SHN_UNDEF}},
			want: nil,
		},
		{
			name: "undefined system openssl import is not flagged",
			syms: []elf.Symbol{{Name: "OPENSSL_init_crypto", Section: elf.SHN_UNDEF}},
			want: nil,
		},
		{
			name: "defined vendored openssl is flagged",
			syms: []elf.Symbol{{Name: "OPENSSL_init_crypto", Section: defined}},
			want: []string{"bundled-openssl"},
		},
		{
			name: "every matching symbol is reported (ReadSymbols dedups)",
			syms: []elf.Symbol{
				{Name: "ring_core_0_17_14__a", Section: defined},
				{Name: "ring_core_0_17_14__b", Section: defined},
				{Name: "GFp_c", Section: defined},
			},
			want: []string{"ring", "ring", "ring"},
		},
		{
			name: "ordinary symbols yield nothing",
			syms: []elf.Symbol{{Name: "main", Section: defined}, {Name: "_start", Section: defined}},
			want: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, definedCryptoBackends(tt.syms))
		})
	}
}

func TestSymbolCrates(t *testing.T) {
	tests := []struct {
		name   string
		symbol string
		want   []string
	}{
		{"v0 nested path", "_RNvNtCsbVdNgxlGHHt_4sha26sha25611compress256", []string{"sha2"}},
		{"v0 static with a vendor suffix", "_RNvNtNtNtCsbVdNgxlGHHt_4sha26sha2563x8611shani_cpuid7STORAGE.0", []string{"sha2"}},
		{"v0 generic instantiation", "_RINvCsct14jbNhUjP_6subtle9black_boxhECshaAvr8uZyoa_11vllm_server", []string{"subtle", "vllm_server"}},
		{"v0 trait impl with a disambiguator", "_RNvXs0_NtCsfXjzTZ1Bo9U_8arrayvec6errorsNtB5_13CapacityError3fmt", []string{"arrayvec"}},
		{"v0 inherent impl", "_RNvMCsgprQLhwv33n_6blake3NtB2_4Hash6to_hex", []string{"blake3"}},
		{"v0 encoding version", "_R0NvCs1234_4sha26digest", []string{"sha2"}},
		{"v0 empty crate disambiguator", "_RNvCs_4ring6digest", []string{"ring"}},
		{"v0 crate without a disambiguator", "_RNvC4ring6digest", []string{"ring"}},
		{"v0 separator before a leading underscore", "_RNvCs1_4__abc3foo", []string{"_abc"}},
		{"v0 separator before a letter is malformed", "_RNvCs1_4_sha23foo", nil},
		{"v0 namespace must be a letter", "_RN1C4sha2", nil},
		{"v0 crate disambiguator must be base-62", "_RCs!@#_4sha2", nil},
		{"v0 impl disambiguator must be base-62", "_RMs-x_C4sha2", nil},
		{"v0 trait definition names the type and trait crates", "_RNvYNtCs1_4sha26Sha256NtCs2_6digest6Digest6digest", []string{"sha2", "digest"}},
		{"v0 generic type argument", "_RINvNtCs1_4core3ptr9drop_glueINtNtCs2_16chacha20poly13056cipher6CipherNtCs3_8chacha204CoreEECs4_3bin", []string{"core", "chacha20poly1305", "chacha20", "bin"}},
		{"v0 trait impl names the impl, type and trait crates", "_RNvXs_Cs1_3binNtCs2_3aes3AesNtCs3_6cipher3Key3new", []string{"bin", "aes", "cipher"}},
		{"v0 reference, slice, array and tuple types", "_RINvC1a1fRL_NtC1b1TQSNtC1c1TANtC1d1Tj20_TNtC1e1ThEE", []string{"a", "b", "c", "d", "e"}},
		{"v0 function pointer type", "_RINvC1a1fFG_UKCNtC1b1TENtC1c1TE", []string{"a", "b", "c"}},
		{"v0 function pointer with a named ABI", "_RINvC1a1fFK6systemNtC1b1TEuE", []string{"a", "b"}},
		{"v0 trait object with an associated type", "_RINvC1a1fDG_NtC1b1Tp4ItemNtC1c1TEL_E", []string{"a", "b", "c"}},
		{"v0 const arguments", "_RINvC1a1fKln2a_KpKRe616263_KVNtC1b1TTj1_EKVNtC1c1TS1xj1_EKVNtC1d1TUNtC1e1TE", []string{"a", "b", "c", "d", "e"}},
		{"v0 pattern type", "_RINvC1a1fWmORm1_mff_NENtC1b1TE", []string{"a", "b"}},
		{"v0 backref before another argument", "_RINvC1a1fB2_NtC1b1TE", []string{"a", "b"}},
		{"v0 unnamed closure", "_RNCNvC1a4main0C1b", []string{"a", "b"}},
		{"v0 nested unnamed closures", "_RINvC1a1fNCNCNvC1b4main00NtC1c1TE", []string{"a", "b", "c"}},
		{"v0 punycode item name", "_RINvC1a1fNtC1b8u4abcdTE", []string{"a", "b"}},
		{"v0 crates before a syntax error are kept", "_RINvC1a1fNtC1b1T!", []string{"a", "b"}},
		{"v0 nesting past the depth limit", "_RINvC1a1f" + strings.Repeat("S", 1<<20) + "NtC1b1TE", []string{"a"}},
		{"v0 leading backref is not followed", "_RNvB2_3foo", nil},
		{"v0 truncated after the namespace tag", "_RN", nil},
		{"v0 length past the end", "_RNvCs1_9sha2", nil},
		{"v0 length with a leading zero", "_RNvCs1_04sha2", nil},
		{"v0 non-identifier crate bytes", "_RNvCs1_4sh.23foo", nil},
		{"v0 punycode crate is not decoded", "_RNvCs1_u4sha23foo", nil},
		{"legacy path", "_ZN4sha26sha25611compress25617h0123456789abcdefE", []string{"sha2"}},
		{"legacy path with a vendor suffix", "_ZN4ring6digest4sha217h0123456789abcdefE.llvm.42", []string{"ring"}},
		{"legacy trait impl names the type and trait crates", "_ZN47_$LT$sha2..Sha256$u20$as$u20$digest..Digest$GT$6digest17h0123456789abcdefE", []string{"sha2", "digest"}},
		{"legacy nested generic impl", "_ZN62_$LT$hmac..Hmac$LT$sha2..Sha256$GT$$u20$as$u20$digest..Mac$GT$6update17h0123456789abcdefE", []string{"hmac", "sha2", "digest"}},
		{"legacy generic argument in a later segment", "_ZN4core3ptr55drop_in_place$LT$aes_gcm..AesGcm$LT$aes..Aes256$GT$$GT$17h0123456789abcdefE", []string{"core", "aes_gcm", "aes"}},
		{"legacy reference type in an impl", "_ZN57_$LT$$RF$mut$u20$md5..Md5$u20$as$u20$core..fmt..Debug$GT$3fmt17h0123456789abcdefE", []string{"md5", "core"}},
		{"C++ nested name is not Rust", "_ZN3foo3barEv", nil},
		{"C++ name with bytes after E is not Rust", "_ZN4sha217h0123456789abcdefEv", nil},
		{"C++ name without a hash segment is not Rust", "_ZN4sha23bazE", nil},
		{"legacy hash must be lowercase hex", "_ZN4sha23baz17h0123456789ABCDEFE", nil},
		{"legacy truncated segment", "_ZN4sha", nil},
		{"legacy unterminated", "_ZN4sha23baz17h0123456789abcdef", nil},
		{"C symbol", "OPENSSL_init_crypto", nil},
		{"plain name starting with _R", "_Rfoo", nil},
		{"empty", "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, symbolCrates(tt.symbol))
		})
	}
}

func TestReadSymbols(t *testing.T) {
	const defined = elf.SectionIndex(1)
	rustSym := elf.Symbol{Name: "_RNvNtCsbVdNgxlGHHt_4sha26sha25611compress256", Section: defined}
	exported := elf.Symbol{Name: "_RNvCs1_6plugin4init", Section: defined}
	cSym := elf.Symbol{Name: "main", Section: defined}

	tests := []struct {
		name   string
		symtab []elf.Symbol
		dynsym []elf.Symbol
		want   Symbols
	}{
		{
			name:   "symtab crates count as an inspected binary",
			symtab: []elf.Symbol{rustSym, cSym},
			want:   Symbols{Crates: []string{"sha2"}, Symtab: true},
		},
		{
			name:   "exported crates alone are read but do not count as inspected",
			dynsym: []elf.Symbol{exported},
			want:   Symbols{Crates: []string{"plugin"}},
		},
		{
			name:   "symtab with no Rust symbols does not count as inspected",
			symtab: []elf.Symbol{cSym},
			dynsym: []elf.Symbol{exported},
			want:   Symbols{Crates: []string{"plugin"}},
		},
		{
			name:   "crates and backends from both tables are merged",
			symtab: []elf.Symbol{rustSym, {Name: "ring_core_0_17_14__sha256", Section: defined}},
			dynsym: []elf.Symbol{exported, rustSym},
			want:   Symbols{Backends: []string{"ring"}, Crates: []string{"plugin", "sha2"}, Symtab: true},
		},
		{
			name: "no tables",
			want: Symbols{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, readSymbols(tt.symtab, tt.dynsym))
		})
	}
}

func TestDefinedCrates(t *testing.T) {
	const defined = elf.SectionIndex(1)

	syms := []elf.Symbol{
		{Name: "_RNvNtCsbVdNgxlGHHt_4sha26sha25611compress256", Section: defined},
		{Name: "_RNvNtCsbVdNgxlGHHt_4sha26sha2566digest", Section: defined},
		{Name: "_RNvCs1_4ring6digest", Section: elf.SHN_UNDEF},
		{Name: "main", Section: defined},
		{Name: "_ZN3foo3barEv", Section: defined},
	}
	require.Equal(t, []string{"sha2", "sha2"}, definedCrates(syms))
}

func TestCrateName(t *testing.T) {
	tests := map[string]string{
		"sha2":            "sha2",
		"aes-gcm":         "aes_gcm",
		"aws-lc-fips-sys": "aws_lc_fips_sys",
		"ed25519-dalek":   "ed25519_dalek",
		"md-5":            "md5",
	}
	for pkg, want := range tests {
		require.Equal(t, want, crateName(pkg), pkg)
	}
}

func TestLinkedCrypto(t *testing.T) {
	denied := map[string]struct{}{"ring": {}, "sha2": {}, "openssl-src": {}}

	tests := []struct {
		name string
		sbom *Sbom
		want []Candidate
	}{
		{"nil sbom", nil, nil},
		{
			name: "runtime denied crate is found with its version",
			sbom: &Sbom{Packages: []Package{{Name: "ring", Version: "0.17.14", Kind: "runtime"}}},
			want: []Candidate{{Name: "ring", Version: "0.17.14", Source: SourceManifest}},
		},
		{
			name: "empty kind is treated as runtime",
			sbom: &Sbom{Packages: []Package{{Name: "sha2", Version: "0.10.8", Kind: ""}}},
			want: []Candidate{{Name: "sha2", Version: "0.10.8", Source: SourceManifest}},
		},
		{
			name: "non-native build dependency is ignored",
			sbom: &Sbom{Packages: []Package{{Name: "ring", Kind: "build"}}},
			want: nil,
		},
		{
			name: "development dependency is ignored",
			sbom: &Sbom{Packages: []Package{{Name: "ring", Kind: "development"}}},
			want: nil,
		},
		{
			name: "native-source build dependency is still caught",
			sbom: &Sbom{Packages: []Package{{Name: "openssl-src", Version: "300.5.0", Kind: "build"}}},
			want: []Candidate{{Name: "openssl-src", Version: "300.5.0", Source: SourceManifest}},
		},
		{
			name: "allowed crate is not flagged",
			sbom: &Sbom{Packages: []Package{{Name: "serde", Kind: "runtime"}}},
			want: nil,
		},
		{
			name: "mixed set reports runtime denied crates and native-source build deps",
			sbom: &Sbom{Packages: []Package{
				{Name: "serde", Kind: "runtime"},
				{Name: "ring", Version: "0.17.14", Kind: "runtime"},
				{Name: "openssl-src", Version: "300.5.0", Kind: "build"},
			}},
			want: []Candidate{
				{Name: "ring", Version: "0.17.14", Source: SourceManifest},
				{Name: "openssl-src", Version: "300.5.0", Source: SourceManifest},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.sbom.LinkedCrypto(denied))
		})
	}
}

func TestCryptoModuleCandidates(t *testing.T) {
	denied := map[string]struct{}{
		"ring": {}, "sha2": {}, "openssl-src": {}, "aws-lc-rs": {}, "aws-lc-fips-sys": {}, "aws-lc-sys": {}, "md-5": {},
	}

	tests := []struct {
		name    string
		sbom    *Sbom
		symbols Symbols
		want    []Candidate
	}{
		{
			name:    "no manifest falls back to symbol backends",
			symbols: Symbols{Backends: []string{"ring", "bundled-openssl"}},
			want: []Candidate{
				{Name: "bundled-openssl", Source: SourceSymbol},
				{Name: "ring", Source: SourceSymbol},
			},
		},
		{
			name:    "manifest crate and its symbol backend dedup to one candidate",
			sbom:    &Sbom{Packages: []Package{{Name: "ring", Version: "0.17.14", Kind: "runtime"}}},
			symbols: Symbols{Backends: []string{"ring"}},
			want:    []Candidate{{Name: "ring", Version: "0.17.14", Source: SourceManifest}},
		},
		{
			name:    "precise fips crate suppresses the coarse aws-lc symbol",
			sbom:    &Sbom{Packages: []Package{{Name: "aws-lc-fips-sys", Version: "0.13.3", Kind: "build"}}},
			symbols: Symbols{Backends: []string{"aws-lc"}},
			want:    []Candidate{{Name: "aws-lc-fips-sys", Version: "0.13.3", Source: SourceManifest}},
		},
		{
			name:    "symbol backend with no manifest crate of its family is kept",
			sbom:    &Sbom{Packages: []Package{{Name: "serde", Kind: "runtime"}}},
			symbols: Symbols{Backends: []string{"aws-lc"}},
			want:    []Candidate{{Name: "aws-lc", Source: SourceSymbol}},
		},
		{
			name: "pure-Rust primitive from the manifest with no symbol",
			sbom: &Sbom{Packages: []Package{{Name: "sha2", Version: "0.10.8", Kind: "runtime"}}},
			want: []Candidate{{Name: "sha2", Version: "0.10.8", Source: SourceManifest}},
		},
		{
			name: "clean binary yields no candidate",
			sbom: &Sbom{Packages: []Package{{Name: "serde", Kind: "runtime"}}},
			want: nil,
		},
		{
			name: "aws-lc-rs wrapper folds into its fips backend, keeping the backend version",
			sbom: &Sbom{Packages: []Package{
				{Name: "aws-lc-rs", Version: "1.13.0", Kind: "runtime"},
				{Name: "aws-lc-fips-sys", Version: "0.13.3", Kind: "build"},
			}},
			symbols: Symbols{Backends: []string{"aws-lc"}},
			want:    []Candidate{{Name: "aws-lc-fips-sys", Version: "0.13.3", Source: SourceManifest}},
		},
		{
			name: "aws-lc-rs wrapper without its fips backend stays a candidate",
			sbom: &Sbom{Packages: []Package{{Name: "aws-lc-rs", Version: "1.13.0", Kind: "runtime"}}},
			want: []Candidate{{Name: "aws-lc-rs", Version: "1.13.0", Source: SourceManifest}},
		},
		{
			name:    "no manifest falls back to crates named by Rust symbols",
			symbols: Symbols{Crates: []string{"core", "serde", "sha2", "std"}},
			want:    []Candidate{{Name: "sha2", Source: SourceSymbol}},
		},
		{
			name:    "a package is matched by its crate name",
			symbols: Symbols{Crates: []string{"aws_lc_rs", "md5"}},
			want: []Candidate{
				{Name: "aws-lc-rs", Source: SourceSymbol},
				{Name: "md-5", Source: SourceSymbol},
			},
		},
		{
			name:    "a symbol crate and its symbol backend dedup to one candidate",
			symbols: Symbols{Backends: []string{"ring"}, Crates: []string{"ring"}},
			want:    []Candidate{{Name: "ring", Source: SourceSymbol}},
		},
		{
			name:    "aws-lc-rs symbol crate folds into its fips backend crate",
			symbols: Symbols{Backends: []string{"aws-lc"}, Crates: []string{"aws_lc_fips_sys", "aws_lc_rs"}},
			want:    []Candidate{{Name: "aws-lc-fips-sys", Source: SourceSymbol}},
		},
		{
			name:    "the manifest is authoritative over symbol crates",
			sbom:    &Sbom{Packages: []Package{{Name: "serde", Kind: "runtime"}}},
			symbols: Symbols{Crates: []string{"sha2"}},
			want:    nil,
		},
		{
			name:    "no manifest and no denied symbol crate yields no candidate",
			symbols: Symbols{Crates: []string{"core", "std"}},
			want:    nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, CryptoModuleCandidates(tt.sbom, denied, tt.symbols))
		})
	}
}

func TestParseAuditable(t *testing.T) {
	want := &Sbom{Packages: []Package{
		{Name: "ring", Version: "0.17.14", Kind: "runtime"},
		{Name: "serde", Version: "1.0.0", Kind: ""},
	}}
	got, err := ParseAuditable(zlibJSON(t, want))
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestParseAuditableRejectsNonZlib(t *testing.T) {
	_, err := ParseAuditable([]byte("not zlib"))
	require.Error(t, err)
}

func TestParseAuditableRejectsZipBomb(t *testing.T) {
	// A small compressed section that inflates past the decompression cap must
	// fail rather than be read unbounded into memory.
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	_, err := io.CopyN(zw, zeroReader{}, maxDecompressed+1)
	require.NoError(t, err)
	require.NoError(t, zw.Close())

	// Assert on the cap specifically: NUL bytes would make json.Unmarshal error
	// on their own, so a bare require.Error would pass even without the guard.
	_, err = ParseAuditable(buf.Bytes())
	require.ErrorContains(t, err, "exceeds")
}

func TestReadAuditableSectionRejectsOversizedSection(t *testing.T) {
	// A section that declares a size over the cap must be rejected before its
	// data is read, so a crafted header cannot force an allocation of that size.
	_, err := readAuditableSection(maxCompressed+1, failReader{t})
	require.ErrorContains(t, err, "over the")
}

func TestReadAuditableSectionParsesValidStream(t *testing.T) {
	want := &Sbom{Packages: []Package{{Name: "ring", Version: "0.17.14", Kind: "runtime"}}}
	raw := zlibJSON(t, want)
	got, err := readAuditableSection(uint64(len(raw)), bytes.NewReader(raw))
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestReadAuditableSectionCapsUnderstatedSize(t *testing.T) {
	// A section whose declared size is small but whose stream inflates past the
	// decompressed cap must fail on the cap, not read unbounded.
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	_, err := io.CopyN(zw, zeroReader{}, maxDecompressed+1)
	require.NoError(t, err)
	require.NoError(t, zw.Close())

	_, err = readAuditableSection(1, &buf)
	require.ErrorContains(t, err, "exceeds")
}

func TestCommentHasRustc(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{"rustc marker present among version strings", []byte("GCC: (GNU) 13.3.1\x00rustc version 1.80.0\x00"), true},
		{"no rust marker", []byte("GCC: (GNU) 13.3.1\x00clang version 17\x00"), false},
		{"marker within the cap is found", append(bytes.Repeat([]byte("x"), 1024), []byte("rustc")...), true},
		{"empty section", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, commentHasRustc(bytes.NewReader(tt.data)))
		})
	}
}

func TestCommentHasRustcBoundsTheRead(t *testing.T) {
	// A marker past the scan limit is not read, proving the prefix is bounded so
	// a crafted large .comment is never materialized whole.
	beyond := append(bytes.Repeat([]byte("x"), commentScanLimit), []byte("rustc")...)
	require.False(t, commentHasRustc(bytes.NewReader(beyond)))

	// An unbounded section consumes at most the cap, not its full declared size.
	cr := &countingReader{}
	require.False(t, commentHasRustc(cr))
	require.LessOrEqual(t, cr.n, commentScanLimit)
}

// countingReader is an infinite source of NUL bytes that records how much was read.
type countingReader struct{ n int }

func (c *countingReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	c.n += len(p)
	return len(p), nil
}

// failReader fails the test if read; it proves the size guard short-circuits
// before touching section data.
type failReader struct{ t *testing.T }

func (f failReader) Read([]byte) (int, error) {
	f.t.Fatal("read attempted on an oversized section; size guard did not short-circuit")
	return 0, nil
}

// zeroReader is an infinite source of NUL bytes, which compress to almost nothing.
type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

func zlibJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	_, err = zw.Write(raw)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

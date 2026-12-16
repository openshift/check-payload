package validations

import (
	"bufio"
	"bytes"
	"context"
	"debug/buildinfo"
	"debug/elf"
	"debug/gosym"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Masterminds/semver/v3"
	"k8s.io/klog/v2"

	"github.com/openshift/check-payload/internal/golang"
	"github.com/openshift/check-payload/internal/rpm"
	"github.com/openshift/check-payload/internal/rust"
	"github.com/openshift/check-payload/internal/types"
)

var (
	// Compile regular expressions once during initialization.
	validateStringsOpensslRegexp = regexp.MustCompile(`libcrypto.so(\.?\d+)*`)

	// Use these symbols for all go versions up to 1.21.13. These symbols
	// changed in version 1.21.13 and again in 1.22
	requiredGolangSymbolsPre12113 = []string{
		"vendor/github.com/golang-fips/openssl-fips/openssl._Cfunc__goboringcrypto_DLOPEN_OPENSSL",
		"vendor/github.com/golang-fips/openssl/openssl._Cfunc__goboringcrypto_DLOPEN_OPENSSL",
		"crypto/internal/boring._Cfunc__goboringcrypto_DLOPEN_OPENSSL",
	}
	requiredGolangSymbolsPre122 = []string{
		"vendor/github.com/golang-fips/openssl-fips/openssl._Cfunc__goboringcrypto_DLOPEN_OPENSSL",
		"vendor/github.com/golang-fips/openssl/openssl._Cfunc__goboringcrypto_DLOPEN_OPENSSL",
		"crypto/internal/boring._Cfunc__goboringcrypto_DLOPEN_OPENSSL",
	}
	requiredGolangSymbolsPost122 = []string{
		"vendor/github.com/golang-fips/openssl/v2.dlopen",
	}

	goLessThan118             = newSemverConstraint("< 1.18")
	goLessThan12113           = newSemverConstraint("< 1.21.13")
	goLessThan122             = newSemverConstraint("< 1.22")
	goGreaterThanOrEqualTo122 = newSemverConstraint(">= 1.22")
	goGreaterThanOrEqualTo126 = newSemverConstraint(">= 1.26")
	goVersionIs126            = newSemverConstraint(">= 1.26, < 1.27")

	// correlates to java 1.8
	JavaClassLessThan52 = newSemverConstraint("< 52")

	// correlates to java 1.11
	JavaClassLessThan55 = newSemverConstraint("< 55")

	// Module names used in ModulesUsed tracking. These must match the
	// "module" field in fips_certified_modules config entries.
	moduleGo      = "go"
	moduleOpenssl = "openssl"

	// Library prefix used to detect openssl linkage in ELF DT_NEEDED.
	libcryptoPrefix = "libcrypto.so"
)

var goFIPSMinVersion string

func SetGoFIPSMinVersion(v string) {
	goFIPSMinVersion = v
}

type Baton struct {
	TopDir       string
	Static       bool
	GoNoCrypto   bool
	GoNativeFIPS bool

	GoVersion       *semver.Version
	GoBuildInfo     *buildinfo.BuildInfo
	GoSymTable      *gosym.Table
	RustAudit       *rust.Sbom
	RustAuditErr    error
	RustSymbols     rust.Symbols
	PythonExtension bool
	ModulesUsed     []string
}

// rustDeniedCrypto is the manifest-signal denylist. getConfig unions the embedded
// floor into it, so an explicit --config cannot shrink it below the shipped set.
var rustDeniedCrypto map[string]struct{}

// SetRustDeniedCrypto sets the denylist. Call once per scan before workers start,
// so it stays race-free. An empty list disables the manifest signal.
func SetRustDeniedCrypto(crates []string) {
	m := make(map[string]struct{}, len(crates))
	for _, c := range crates {
		m[c] = struct{}{}
	}
	rustDeniedCrypto = m
}

// certifiedModule is a configured attestation for one module name: the version
// range a detected provider crate must satisfy. An empty range attests on the
// name alone.
type certifiedModule struct {
	minVersion string
	maxVersion string
}

// accepts reports whether a detected crate version satisfies this entry. A crate
// with no version (a symbol-only backend) cannot satisfy a configured range.
func (cm certifiedModule) accepts(version string) bool {
	if cm.minVersion == "" && cm.maxVersion == "" {
		return true
	}
	atLeast, atMost := types.VersionInRange(version, cm.minVersion, cm.maxVersion)
	return atLeast && atMost
}

// rustCertifiedModules maps each attested module name to its configured version
// ranges. A detected Rust provider passes the inline gate only if it is named
// here and its crate version satisfies one of the ranges.
var rustCertifiedModules map[string][]certifiedModule

// SetRustCertifiedModules records the attested modules and their version ranges.
// Call once per scan before workers start, so it stays race-free.
func SetRustCertifiedModules(modules []types.FipsModule) {
	m := make(map[string][]certifiedModule, len(modules))
	for _, mod := range modules {
		m[mod.Module] = append(m[mod.Module], certifiedModule{
			minVersion: mod.CertifiedArtifactMinVersion,
			maxVersion: mod.CertifiedArtifactMaxVersion,
		})
	}
	rustCertifiedModules = m
}

type ValidationFn func(ctx context.Context, path string, baton *Baton) *types.ValidationError

var validationFns = map[string][]ValidationFn{
	"go": {
		_loadGoSymbols,
		validateGoNativeFIPS,
		validateGoCgo,
		validateGoCGOInit,
		validateGoSymbols,
		validateGoStatic,
		validateGoOpenssl,
		validateGoTagsAndExperiment,
	},
	"exe": {
		validateNotStatic,
		validateExeOpenssl,
	},
	"rust": {
		validateExeOpenssl, // record system-OpenSSL linkage as positive evidence
		validateRustCrypto, // attestation-first verdict; also owns the static rule
	},
}

// This must be run before any Go validation.
func _loadGoSymbols(_ context.Context, path string, baton *Baton) *types.ValidationError {
	symtable, err := golang.ReadTable(path, baton.GoBuildInfo)
	if err != nil {
		return types.NewValidationError(fmt.Errorf("go: could not read table for %v: %w", filepath.Base(path), err))
	}
	if len(symtable.Funcs) == 0 {
		return types.NewValidationError(fmt.Errorf("go: symbol table for %v has no functions (pclntab may be corrupt)", filepath.Base(path)))
	}
	baton.GoSymTable = symtable
	if !isUsingCryptoModule(baton.GoSymTable) {
		baton.GoNoCrypto = true
	}
	return nil
}

func validateGoNativeFIPS(_ context.Context, _ string, baton *Baton) *types.ValidationError {
	if baton.GoNoCrypto {
		return nil
	}
	// Go <= 1.25: native FIPS doesn't exist.
	if !goGreaterThanOrEqualTo126.Check(baton.GoVersion) {
		return nil
	}
	// Go 1.26: dual mode. No FIPS GODEBUG means golang-fips/OpenSSL path.
	if goVersionIs126.Check(baton.GoVersion) && !hasGodebugFIPS140Enabled(baton) {
		if hasGOFIPS140Certified(baton) {
			klog.Warningf("go %s: GOFIPS140 is set but DefaultGODEBUG does not contain fips140={auto,on,only}; "+
				"binary has native FIPS module compiled in but no build-time activation — falling through to legacy OpenSSL checks. "+
				"Set //go:debug fips140=auto (or use RH go-toolset which injects fips140=on automatically)", baton.GoVersion)
		}
		return nil
	}
	// Go >= 1.27 OR (Go 1.26 + fips140 enabled): enforce native FIPS rules.
	if !hasGodebugFIPS140Enabled(baton) {
		return types.NewValidationError(types.ErrGoFIPSNotEnabled)
	}
	if !hasGOFIPS140Certified(baton) {
		return types.NewValidationError(types.ErrGoFIPSNotCertified)
	}
	baton.GoNativeFIPS = true
	baton.ModulesUsed = append(baton.ModulesUsed, moduleGo)
	return nil
}

// fips140ActiveModes are DefaultGODEBUG values that activate the native
// FIPS 140 module at runtime. "auto" defers to host FIPS state, "on" and
// "only" force FIPS unconditionally (the RH Go 1.26 toolchain defaults
// to "on" when GOFIPS140 is set).
var fips140ActiveModes = map[string]bool{
	"fips140=auto": true,
	"fips140=on":   true,
	"fips140=only": true,
}

func hasGodebugFIPS140Enabled(baton *Baton) bool {
	for _, bs := range baton.GoBuildInfo.Settings {
		if bs.Key == "DefaultGODEBUG" || bs.Key == "GODEBUG" {
			for _, kv := range strings.Split(bs.Value, ",") {
				if fips140ActiveModes[strings.TrimSpace(kv)] {
					return true
				}
			}
		}
	}
	return false
}

func hasGOFIPS140Certified(baton *Baton) bool {
	for _, bs := range baton.GoBuildInfo.Settings {
		if bs.Key == "GOFIPS140" {
			if bs.Value == "" || bs.Value == "off" {
				return false
			}
			if goFIPSMinVersion != "" {
				atLeast, _ := types.VersionInRange(bs.Value, goFIPSMinVersion, "")
				return atLeast
			}
			return true
		}
	}
	return false
}

func validateGoSymbols(_ context.Context, _ string, baton *Baton) *types.ValidationError {
	if baton.GoNoCrypto || baton.GoNativeFIPS {
		return nil
	}
	requiredGolangSymbols := requiredGolangSymbolsPost122
	if goLessThan118.Check(baton.GoVersion) {
		return nil
	} else if goLessThan12113.Check(baton.GoVersion) {
		requiredGolangSymbols = requiredGolangSymbolsPre12113
	} else if goLessThan122.Check(baton.GoVersion) {
		requiredGolangSymbols = requiredGolangSymbolsPre122
	}
	if !golang.ExpectedSyms(requiredGolangSymbols, baton.GoSymTable) {
		return types.NewValidationError(types.ErrGoMissingSymbols)
	}

	return nil
}

func isUsingCryptoModule(symtable *gosym.Table) bool {
	for _, fn := range symtable.Funcs {
		if strings.Contains(fn.Name, "crypto") {
			return true
		}
	}
	return false
}

func validateGoCgo(_ context.Context, _ string, baton *Baton) *types.ValidationError {
	if baton.GoNoCrypto || baton.GoNativeFIPS {
		return nil
	}
	if goLessThan118.Check(baton.GoVersion) {
		return nil
	}
	for _, bs := range baton.GoBuildInfo.Settings {
		if bs.Key == "CGO_ENABLED" && bs.Value == "1" {
			return nil
		}
	}
	return types.NewValidationError(types.ErrGoNotCgoEnabled)
}

func validateGoTagsAndExperiment(_ context.Context, _ string, baton *Baton) *types.ValidationError {
	if baton.GoNativeFIPS {
		return nil
	}
	badTags := []string{"no_openssl"}
	goodTags := []string{"strictfipsruntime"}

	if goLessThan118.Check(baton.GoVersion) {
		return nil
	}

	// check for tags
	tagResult := func() *types.ValidationError {
		tags := "x"
		for _, bs := range baton.GoBuildInfo.Settings {
			if bs.Key == "-tags" {
				tags = "," + bs.Value + ","
				break
			}
		}
		if tags == "x" {
			return types.NewValidationError(types.ErrGoNoTags).SetWarning()
		}

		// Check for invalid tags.
		for _, tag := range badTags {
			if strings.Contains(tags, ","+tag+",") {
				return types.NewValidationError(fmt.Errorf("%w: %v", types.ErrGoInvalidTag, tag))
			}
		}

		// Check for required tags.
		for _, tag := range goodTags {
			if !strings.Contains(tags, ","+tag+",") {
				return types.NewValidationError(fmt.Errorf("%w: %v", types.ErrGoMissingTag, tag)).SetWarning()
			}
		}

		return nil
	}()

	// check for GOEXPERIMENT``
	expResult := func() *types.ValidationError {
		for _, bs := range baton.GoBuildInfo.Settings {
			if bs.Key == "GOEXPERIMENT" && !strings.Contains(bs.Value, "strictfipsruntime") {
				return types.NewValidationError(types.ErrGoNotGoExperiment)
			}
		}
		return nil
	}()

	// see https://github.com/openshift/check-payload/pull/143#issuecomment-1847671130
	if tagResult != nil && expResult != nil {
		return tagResult
	}

	return nil
}

func validateGoStatic(ctx context.Context, path string, baton *Baton) *types.ValidationError {
	if baton.GoNoCrypto || baton.GoNativeFIPS {
		return nil
	}
	return validateNotStatic(ctx, path, baton)
}

func validateGoOpenssl(_ context.Context, path string, baton *Baton) *types.ValidationError {
	if baton.GoNoCrypto || baton.GoNativeFIPS {
		return nil
	}
	// All legacy golang-fips binaries use OpenSSL — tag for module artifact check (Phase 4).
	baton.ModulesUsed = append(baton.ModulesUsed, moduleOpenssl)
	if goGreaterThanOrEqualTo122.Check(baton.GoVersion) {
		return nil
	}
	// Go < 1.22: also verify the libcrypto version string in the binary matches
	// an actual .so in the image.
	if err := validateStringsOpenssl(path, baton); err != nil {
		return types.NewValidationError(err)
	}
	return nil
}

func validateGoCGOInit(_ context.Context, path string, baton *Baton) *types.ValidationError {
	if baton.GoNoCrypto || baton.GoNativeFIPS {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return types.NewValidationError(err)
	}
	defer f.Close()

	stream := bufio.NewReader(f)

	cgoInitFound := false
	const size int = 1 * 1024 * 1024
	buf := make([]byte, size)

	for {
		n, err := stream.Read(buf)
		if err != nil && err != io.EOF {
			return types.NewValidationError(err)
		}
		if n == 0 || err == io.EOF {
			break
		}
		if bytes.Contains(buf, []byte("cgo_init")) || bytes.Contains(buf, []byte("_cgo_topofstack")) {
			cgoInitFound = true
			break
		}
	}

	if !cgoInitFound {
		return types.NewValidationError(types.ErrGoNoCgoInit)
	}

	return nil
}

// scan the binary for multiple libcrypto libraries
func validateStringsOpenssl(path string, baton *Baton) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	stream := bufio.NewReader(f)

	libcryptoVersion := ""
	haveMultipleLibcrypto := false

	const size int = 1 * 1024 * 1024
	buf := make([]byte, size)

	for {
		n, err := stream.Read(buf)
		if err != nil && err != io.EOF {
			return err
		}
		if n == 0 || err == io.EOF {
			break
		}

		binaryLibcryptoVersion := string(validateStringsOpensslRegexp.Find(buf))
		if binaryLibcryptoVersion == "" {
			continue
		}
		if libcryptoVersion != "" && libcryptoVersion != binaryLibcryptoVersion {
			// Have different libcrypto versions in the same binary.
			haveMultipleLibcrypto = true
		}
		libcryptoVersion = binaryLibcryptoVersion
	}

	if libcryptoVersion == "" {
		return types.ErrLibcryptoMissing
	}

	if haveMultipleLibcrypto {
		return types.ErrLibcryptoMany
	}

	// check for openssl library within container image
	opensslInnerPath := filepath.Join(baton.TopDir, "usr", "lib64", libcryptoVersion)
	if _, err := os.Lstat(opensslInnerPath); err != nil {
		return fmt.Errorf("%w: %v", types.ErrLibcryptoSoMissing, libcryptoVersion)
	}

	return nil
}

func validateExeOpenssl(_ context.Context, path string, baton *Baton) *types.ValidationError {
	if baton.Static {
		return nil
	}
	exe, err := elf.Open(path)
	if err != nil {
		return nil
	}
	defer exe.Close()

	libs, err := exe.ImportedLibraries()
	if err != nil {
		return nil
	}
	for _, lib := range libs {
		if strings.HasPrefix(lib, libcryptoPrefix) {
			baton.ModulesUsed = append(baton.ModulesUsed, moduleOpenssl)
			return nil
		}
	}
	return nil
}

func validateNotStatic(_ context.Context, _ string, baton *Baton) *types.ValidationError {
	if !baton.Static {
		return nil
	}
	return types.NewValidationError(types.ErrNotDynLinked)
}

func isGoExecutable(path string, baton *Baton) (bool, error) {
	bi, err := buildinfo.ReadFile(path)
	if err != nil {
		// We do not return an error from buildinfo.ReadFile here because
		// it can either be about non-readable binary or a non-binary, and
		// it is somewhat complicated to distinguish between the two.
		return false, nil
	}

	baton.GoBuildInfo = bi
	// Remove the go prefix.
	ver := strings.TrimPrefix(bi.GoVersion, "go")
	// Remove a potential suffix after a space.
	if i := strings.IndexByte(ver, ' '); i != -1 {
		ver = ver[:i]
	}
	baton.GoVersion, err = semver.NewVersion(ver)
	if err != nil {
		return false, err
	}

	return true, nil
}

// isRustExecutable reports whether path is a Rust binary, and caches its
// cargo-auditable manifest on the baton for the crypto validator.
func isRustExecutable(path string, baton *Baton) (bool, error) {
	exe, err := elf.Open(path)
	if err != nil {
		return false, nil
	}
	defer exe.Close()
	return inspectRust(exe, baton), nil
}

// isPyO3Module reports whether path is a Rust CPython extension module, such
// as one built with PyO3: a shared library with no interpreter that exports a
// PyInit_ function. It caches the module's crypto evidence like
// isRustExecutable.
func isPyO3Module(path string, baton *Baton) bool {
	lib, err := elf.Open(path)
	if err != nil {
		return false
	}
	defer lib.Close()
	if lib.Type != elf.ET_DYN || hasInterpreter(lib) || !exportsPyInit(lib) {
		return false
	}
	baton.PythonExtension = inspectRust(lib, baton)
	return baton.PythonExtension
}

func hasInterpreter(f *elf.File) bool {
	return slices.ContainsFunc(f.Progs, func(p *elf.Prog) bool { return p.Type == elf.PT_INTERP })
}

func exportsPyInit(f *elf.File) bool {
	syms, err := f.DynamicSymbols()
	if err != nil {
		return false
	}
	return slices.ContainsFunc(syms, func(s elf.Symbol) bool {
		return s.Section != elf.SHN_UNDEF && strings.HasPrefix(s.Name, "PyInit_")
	})
}

// inspectRust reports whether f was built by rustc, and if so records its
// symbol evidence and cargo-auditable manifest on the baton.
func inspectRust(f *elf.File, baton *Baton) bool {
	if !rust.IsRustExecutable(f) {
		return false
	}
	baton.RustSymbols = rust.ReadSymbols(f)
	// A Rust binary without cargo-auditable is still Rust. An absent manifest
	// warns. A present-but-unparseable one is recorded to fail closed.
	if sbom, err := rust.ReadAuditable(f); err != nil {
		baton.RustAuditErr = err
	} else {
		baton.RustAudit = sbom
	}
	return true
}

// validateRustCrypto renders a FIPS verdict for a Rust binary from positive
// provider evidence, attestation first. An attested bundled provider passes even
// when statically linked, because the binary carries its own certified crypto.
// System OpenSSL linkage (recorded by validateExeOpenssl) is the compliant
// dynamic case, but only when a manifest or the symbol table showed what else
// the binary carries. A PyO3 module uses the crypto of the Python process that
// loads it, so one that could be inspected and bundles no provider passes.
// Otherwise it falls back to the static rule, and then to an inconclusive
// warning: the denylist is non-exhaustive, so an absent hit is not proof of
// compliance.
func validateRustCrypto(_ context.Context, _ string, baton *Baton) *types.ValidationError {
	// A present-but-unparseable manifest is corrupt audit evidence. Fail closed
	// rather than fall through to the absent-manifest warning.
	if baton.RustAuditErr != nil {
		return types.NewValidationError(fmt.Errorf("%w: %w", types.ErrRustInvalidAuditable, baton.RustAuditErr))
	}
	candidates := rust.CryptoModuleCandidates(baton.RustAudit, rustDeniedCrypto, baton.RustSymbols)
	attested, unattested := classifyRustCandidates(candidates, rustCertifiedModules)

	hasSystemOpenssl := slices.Contains(baton.ModulesUsed, moduleOpenssl)
	baton.ModulesUsed = append(baton.ModulesUsed, attested...)

	if len(unattested) > 0 {
		return types.NewValidationError(fmt.Errorf("%w (%s)", types.ErrRustBundledCrypto, strings.Join(unattested, ", ")))
	}
	if len(attested) > 0 {
		return nil // attested bundled provider; static linkage is expected
	}
	inspected := baton.RustAudit != nil || baton.RustSymbols.Symtab
	if hasSystemOpenssl && inspected {
		return nil // system OpenSSL FIPS provider: the compliant dynamic case
	}
	if baton.PythonExtension {
		if inspected {
			return nil
		}
		return types.NewValidationError(types.ErrRustNoAuditable).SetWarning()
	}
	if baton.Static {
		// No provider and statically linked, so it cannot use the system crypto.
		return types.NewValidationError(types.ErrNotDynLinked)
	}
	if baton.RustAudit != nil {
		return types.NewValidationError(types.ErrRustNoProvider).SetWarning()
	}
	return types.NewValidationError(types.ErrRustNoAuditable).SetWarning()
}

// classifyRustCandidates splits candidates into attested module names and
// unattested labels, enforcing each module's configured version range.
func classifyRustCandidates(candidates []rust.Candidate, certified map[string][]certifiedModule) (attested, unattested []string) {
	for _, c := range candidates {
		if attestRustCandidate(c, certified) {
			attested = append(attested, c.Name)
		} else {
			unattested = append(unattested, rustCandidateLabel(c))
		}
	}
	return attested, unattested
}

// attestRustCandidate reports whether a candidate matches a configured module
// name at an accepted version.
func attestRustCandidate(c rust.Candidate, certified map[string][]certifiedModule) bool {
	for _, entry := range certified[c.Name] {
		if entry.accepts(c.Version) {
			return true
		}
	}
	return false
}

// rustCandidateLabel renders a candidate for an error message, including the
// crate version when the manifest supplied one.
func rustCandidateLabel(c rust.Candidate) string {
	if c.Version != "" {
		return c.Name + " " + c.Version
	}
	return c.Name
}

// isStatic tells if exe is a static binary.
func isStatic(exe *elf.File) bool {
	for _, p := range exe.Progs {
		// Static binaries do not have a PT_INTERP program.
		if p.Type == elf.PT_INTERP {
			return false
		}
	}
	return true
}

// isElfExe checks if path is an ELF executable (which most probably means
// it is a Linux binary). For ELF executables, it also checks if the binary
// is dynamic or static, and sets baton.Dynamic accordingly.
func isElfExe(path string, baton *Baton) (bool, error) {
	exe, err := elf.Open(path)
	if err != nil {
		var elfErr *elf.FormatError
		if errors.As(err, &elfErr) || err == io.EOF { //nolint:errorlint // See https://github.com/polyfloyd/go-errorlint/pull/45.
			// Not an ELF.
			return false, nil
		}
		// Error accessing the file.
		return false, err
	}
	defer exe.Close()
	switch exe.Type {
	case elf.ET_EXEC:
		baton.Static = isStatic(exe)
		return true, nil
	case elf.ET_DYN: // Either a binary or a shared object.
		pie, err := golang.IsPie(exe)
		if err != nil || !pie {
			return false, err
		}
		baton.Static = isStatic(exe)
		return true, nil
	}
	// Unknown ELF file, so not a binary.
	return false, nil
}

func ScanBinary(ctx context.Context, topDir, innerPath string, rpmIgnores map[string]types.IgnoreLists, errIgnores ...types.ErrIgnoreList) *types.ScanResult {
	baton := &Baton{TopDir: topDir}
	res := types.NewScanResult().SetPath(innerPath)

	path := filepath.Join(topDir, innerPath)

	// We are only interested in Linux binaries.
	elf, err := isElfExe(path, baton)
	if err != nil {
		return res.SetError(err)
	}
	if !elf && !isPyO3Module(path, baton) {
		return res.Skipped()
	}

	var checks []ValidationFn
	if baton.PythonExtension {
		checks = validationFns["rust"]
	} else {
		goBinary, err := isGoExecutable(path, baton)
		if err != nil {
			return res.SetError(err)
		}
		rustBinary := false
		if !goBinary {
			if rustBinary, err = isRustExecutable(path, baton); err != nil {
				return res.SetError(err)
			}
		}
		switch {
		case goBinary:
			checks = validationFns["go"]
		case rustBinary:
			checks = validationFns["rust"]
		default:
			checks = validationFns["exe"]
		}
	}

checks:
	for _, fn := range checks {
		if err := fn(ctx, path, baton); err != nil {
			// See if the error is to be ignored.
			for _, list := range errIgnores {
				if list.Ignore(innerPath, err.Error) {
					continue checks
				}
			}
			if res.RPM == "" {
				// Find out which rpm the file belongs to. For performance reasons,
				// only do it for files that failed validation.
				rpm, rpmErr := rpm.NameFromFile(ctx, topDir, innerPath)
				if rpmErr != nil {
					klog.Info(rpmErr) // XXX: a minor warning.
				} else {
					res.SetRPM(rpm)
				}
			}
			// See if the error is to be ignored for the rpm.
			if res.RPM != "" && len(rpmIgnores) > 0 {
				if i, ok := rpmIgnores[res.RPM]; ok {
					if i.ErrIgnores.Ignore(innerPath, err.Error) {
						continue
					}
				}
			}
			return res.SetModulesUsed(baton.ModulesUsed).SetValidationError(err)
		}
	}

	return res.SetModulesUsed(baton.ModulesUsed).Success()
}

// newSemverConstraint is like semver.NewConstraint but panics if the expression cannot be parsed.
// It simplifies safe initialization of global variables holding preparsed constraints.
func newSemverConstraint(str string) *semver.Constraints {
	c, err := semver.NewConstraint(str)
	if err != nil {
		panic(fmt.Errorf("semver: can't parse constraint %v: %w", str, err))
	}
	return c
}

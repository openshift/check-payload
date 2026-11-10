package validations

import (
	"debug/buildinfo"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/openshift/check-payload/internal/golang"
	"github.com/openshift/check-payload/internal/types"
)

// moduleBuildInfo builds module metadata the way the toolchain records it for
// module-mode builds: a main module path plus its dependency list.
func moduleBuildInfo(main string, deps ...string) *buildinfo.BuildInfo {
	bi := &buildinfo.BuildInfo{Main: debug.Module{Path: main}}
	for _, dep := range deps {
		bi.Deps = append(bi.Deps, &debug.Module{Path: dep})
	}
	return bi
}

func TestMatchGoCryptoTargets(t *testing.T) {
	bin := &golang.Binary{Functions: []golang.Function{
		{Package: "example.org/primitive", Symbol: "example.org/primitive.Key"},
		{Package: "example.org/primitive", Symbol: "example.org/primitive.Other"},
		{Package: "example.org/primitive/sub", Symbol: "example.org/primitive/sub.Key"},
		{Package: "vendor/example.org/primitive", Symbol: "vendor/example.org/primitive.Key"},
		{Package: "other/vendor/example.org/primitive", Symbol: "other/vendor/example.org/primitive.Key"},
	}}
	target := types.GoCryptoTarget{Package: "example.org/primitive", Symbol: "example.org/primitive.Key", Reason: "review use", Reference: "ticket"}
	component, toolchain := MatchGoCryptoTargets(bin, []types.GoCryptoTarget{target})
	if len(component) != 2 || !strings.Contains(component[1], "vendor/example.org/primitive.Key") || !strings.Contains(component[0], "review use (ticket)") {
		t.Fatalf("exact matching/vendor identity/explanation: %+v", component)
	}
	if len(toolchain) != 0 {
		t.Fatalf("without module build information nothing is toolchain-provided: %+v", toolchain)
	}
	target.Symbol = ""
	component, _ = MatchGoCryptoTargets(bin, []types.GoCryptoTarget{target})
	if len(component) != 3 {
		t.Fatalf("package selector should match only exact package: %+v", component)
	}
	if component, _ := MatchGoCryptoTargets(bin, nil); len(component) != 0 {
		t.Fatalf("no targets: %+v", component)
	}
	pqc := types.GoCryptoTarget{Lens: "pqc", Godebug: "tlssecpmlkem", Disallow: "0", Reason: "review use"}
	component, toolchain = MatchGoCryptoTargets(bin, []types.GoCryptoTarget{pqc, target})
	if len(component) != 3 || len(toolchain) != 0 {
		t.Fatalf("pqc lens must not select functions: %+v %+v", component, toolchain)
	}
}

func TestMatchGoCryptoTargetsToolchainProvided(t *testing.T) {
	vendored := []golang.Function{
		{Package: "crypto/tls", Symbol: "crypto/tls.Dial"},
		{Package: "vendor/golang.org/x/crypto/chacha20poly1305", Symbol: "vendor/golang.org/x/crypto/chacha20poly1305.New"},
	}
	target := types.GoCryptoTarget{Package: "golang.org/x/crypto/chacha20poly1305", Reason: "not FIPS validated", Reference: "DPTP-5284"}

	toolchain := &golang.Binary{Functions: vendored, BuildInfo: moduleBuildInfo("example.com/tlstool")}
	component, toolchainFindings := MatchGoCryptoTargets(toolchain, []types.GoCryptoTarget{target})
	if len(component) != 0 || len(toolchainFindings) != 1 {
		t.Fatalf("stdlib-vendored match must be toolchain-provided: %+v %+v", component, toolchainFindings)
	}
	if !strings.Contains(toolchainFindings[0], "toolchain stdlib-vendored") || !strings.Contains(toolchainFindings[0], "DPTP-5284") {
		t.Fatalf("toolchain finding must be labeled and explained: %s", toolchainFindings[0])
	}

	// A component that requires x/crypto itself can contribute the package,
	// so its vendor-prefixed matches stay component-owned.
	inGraph := &golang.Binary{Functions: vendored, BuildInfo: moduleBuildInfo("example.com/tlstool", "golang.org/x/crypto")}
	component, toolchainFindings = MatchGoCryptoTargets(inGraph, []types.GoCryptoTarget{target})
	if len(component) != 1 || len(toolchainFindings) != 0 {
		t.Fatalf("x/crypto in the module graph keeps matches component-owned: %+v %+v", component, toolchainFindings)
	}

	// An unknown vendor/-prefixed package is a component vendor tree, not
	// the toolchain's GOROOT vendor tree.
	unknown := &golang.Binary{
		Functions: []golang.Function{{Package: "vendor/example.org/primitive", Symbol: "vendor/example.org/primitive.Key"}},
		BuildInfo: moduleBuildInfo("example.com/tool"),
	}
	primitive := types.GoCryptoTarget{Package: "example.org/primitive", Reason: "review use"}
	component, toolchainFindings = MatchGoCryptoTargets(unknown, []types.GoCryptoTarget{primitive})
	if len(component) != 1 || len(toolchainFindings) != 0 {
		t.Fatalf("component vendor tree must not be toolchain-provided: %+v %+v", component, toolchainFindings)
	}

	if component, toolchain := MatchGoCryptoTargets(nil, []types.GoCryptoTarget{target}); component != nil || toolchain != nil {
		t.Fatalf("nil binary: %+v %+v", component, toolchain)
	}
}

func TestMatchGoDebugTargets(t *testing.T) {
	target := types.GoCryptoTarget{Lens: "pqc", Godebug: "tlssecpmlkem", Disallow: "0", Reason: "ML-KEM hybrid key exchange disabled", Reference: "OCPSTRAT-3446"}
	setting := func(key, value string) debug.BuildSetting {
		return debug.BuildSetting{Key: key, Value: value}
	}
	cases := []struct {
		name string
		bin  *golang.Binary
		want string
	}{
		{
			"module default",
			&golang.Binary{BuildInfo: &buildinfo.BuildInfo{Settings: []debug.BuildSetting{setting("DefaultGODEBUG", "fips140=auto,tlssecpmlkem=0")}}},
			"DefaultGODEBUG tlssecpmlkem=0",
		},
		{
			"allowed value",
			&golang.Binary{BuildInfo: &buildinfo.BuildInfo{Settings: []debug.BuildSetting{setting("DefaultGODEBUG", "tlssecpmlkem=1")}}},
			"",
		},
		{
			"absent setting keeps toolchain default",
			&golang.Binary{BuildInfo: &buildinfo.BuildInfo{Settings: []debug.BuildSetting{setting("DefaultGODEBUG", "fips140=auto")}}},
			"",
		},
		{
			"build-time override wins",
			&golang.Binary{BuildInfo: &buildinfo.BuildInfo{Settings: []debug.BuildSetting{setting("DefaultGODEBUG", "tlssecpmlkem=0"), setting("GODEBUG", "tlssecpmlkem=1")}}},
			"",
		},
		{
			"build-time override disallowed",
			&golang.Binary{BuildInfo: &buildinfo.BuildInfo{Settings: []debug.BuildSetting{setting("DefaultGODEBUG", "tlssecpmlkem=1"), setting("GODEBUG", "tlssecpmlkem=0")}}},
			"GODEBUG tlssecpmlkem=0",
		},
		{"no build info", &golang.Binary{}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := MatchGoDebugTargets(tc.bin, []types.GoCryptoTarget{target})
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected findings: %+v", got)
				}
				return
			}
			if len(got) != 1 || !strings.Contains(got[0], tc.want) || !strings.Contains(got[0], "OCPSTRAT-3446") {
				t.Fatalf("finding missing or unexplained: %+v", got)
			}
		})
	}
	// The fips lens selects functions, never GODEBUG values.
	fips := types.GoCryptoTarget{Package: "example.org/primitive", Reason: "review", Godebug: "tlssecpmlkem"}
	bin := &golang.Binary{BuildInfo: &buildinfo.BuildInfo{Settings: []debug.BuildSetting{setting("DefaultGODEBUG", "tlssecpmlkem=0")}}}
	if got := MatchGoDebugTargets(bin, []types.GoCryptoTarget{fips}); len(got) != 0 {
		t.Fatalf("fips lens must not select GODEBUG values: %+v", got)
	}
}

func TestGoCryptoReadFailureIsWarning(t *testing.T) {
	res := ScanGoCryptoTargets(t.TempDir(), "/missing", []types.GoCryptoTarget{{Package: "example.org/primitive", Reason: "review"}})
	if res == nil || !res.IsLevel(types.Warning) || !strings.Contains(res.Error.Error.Error(), "detection incomplete") {
		t.Fatalf("read failure must be incomplete detection, got %+v", res)
	}
}

// buildGoFixture compiles a small module-mode binary in a temporary
// directory and returns the directory holding it as "tool".
func buildGoFixture(t *testing.T, goDirective, main string) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":  "module example.com/fixture\n\ngo " + goDirective + "\n",
		"main.go": main,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("go", "build", "-o", filepath.Join(dir, "tool"), ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=", "GOWORK=off")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fixture: %v\n%s", err, output)
	}
	return dir
}

// A binary whose module graph has no golang.org/x/crypto gets its
// vendor/-prefixed matches from the toolchain's GOROOT vendor tree: linking
// crypto/tls retains vendor/golang.org/x/crypto/chacha20poly1305. Those
// matches must be reported as toolchain-provided, not as review evidence,
// and a go1.26 module must not trip the pqc lens.
func TestScanGoCryptoTargetsStdlibVendored(t *testing.T) {
	dir := buildGoFixture(t, "1.26.0", "package main\nimport (\"crypto/tls\"; \"fmt\")\nfunc main() { fmt.Println(len(tls.CipherSuites())) }\n")
	targets := []types.GoCryptoTarget{
		{Package: "golang.org/x/crypto/chacha20poly1305", Reason: "chacha20poly1305 is not FIPS validated", Reference: "DPTP-5284"},
		{Lens: "pqc", Godebug: "tlssecpmlkem", Disallow: "0", Reason: "ML-KEM hybrid key exchange groups are excluded", Reference: "OCPSTRAT-3446"},
	}
	res := ScanGoCryptoTargets(dir, "/tool", targets)
	if res == nil {
		t.Fatal("expected a result for a Go executable")
	}
	if !res.IsLevel(types.Warning) {
		t.Fatalf("matches are warnings, got %+v", res)
	}
	msg := res.Error.Error.Error()
	if !strings.Contains(msg, "(toolchain-provided)") || !strings.Contains(msg, "toolchain stdlib-vendored") {
		t.Fatalf("toolchain-provided classification missing: %s", msg)
	}
	if strings.Contains(msg, "(requires review)") {
		t.Fatalf("a go1.26 fixture must not trip the pqc lens: %s", msg)
	}
}

// A module with an older go directive gets DefaultGODEBUG values that
// exclude ML-KEM hybrid key exchange groups (tlssecpmlkem=0); the pqc lens
// reports that as review evidence. An absent setting such as tlsmlkem for
// a go1.25 module keeps its toolchain default and is not reported.
func TestScanGoCryptoTargetsGodebugLens(t *testing.T) {
	dir := buildGoFixture(t, "1.25.0", "package main\nimport (\"crypto/tls\"; \"fmt\")\nfunc main() { fmt.Println(len(tls.CipherSuites())) }\n")
	targets := []types.GoCryptoTarget{
		{Lens: "pqc", Godebug: "tlssecpmlkem", Disallow: "0", Reason: "ML-KEM hybrid key exchange groups are excluded", Reference: "OCPSTRAT-3446"},
		{Lens: "pqc", Godebug: "tlsmlkem", Disallow: "0", Reason: "X25519MLKEM768 is excluded", Reference: "OCPSTRAT-3446"},
	}
	res := ScanGoCryptoTargets(dir, "/tool", targets)
	if res == nil {
		t.Fatal("expected a result for a Go executable")
	}
	if !res.IsLevel(types.Warning) {
		t.Fatalf("matches are warnings, got %+v", res)
	}
	msg := res.Error.Error.Error()
	if !strings.Contains(msg, "(requires review)") || !strings.Contains(msg, "DefaultGODEBUG tlssecpmlkem=0") {
		t.Fatalf("disallowed module default must be reported for review: %s", msg)
	}
	if strings.Contains(msg, "tlsmlkem") {
		t.Fatalf("absent settings must keep their toolchain default: %s", msg)
	}
}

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
func moduleBuildInfo(deps ...string) *buildinfo.BuildInfo {
	bi := &buildinfo.BuildInfo{Main: debug.Module{Path: "example.com/tool"}}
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
	component := MatchGoCryptoTargets(bin, []types.GoCryptoTarget{target})
	if len(component) != 2 || !strings.Contains(component[1], "vendor/example.org/primitive.Key") || !strings.Contains(component[0], "review use (ticket)") {
		t.Fatalf("exact matching/vendor identity/explanation: %+v", component)
	}
	target.Symbol = ""
	component = MatchGoCryptoTargets(bin, []types.GoCryptoTarget{target})
	if len(component) != 3 {
		t.Fatalf("package selector should match only exact package: %+v", component)
	}
	if component := MatchGoCryptoTargets(bin, nil); len(component) != 0 {
		t.Fatalf("no targets: %+v", component)
	}
	pqc := types.GoCryptoTarget{Lens: "pqc", Godebug: "tlssecpmlkem", Disallow: "0", Reason: "review use"}
	component = MatchGoCryptoTargets(bin, []types.GoCryptoTarget{pqc, target})
	if len(component) != 3 {
		t.Fatalf("pqc lens must not select functions: %+v", component)
	}
}

func TestMatchGoCryptoTargetsStdlibExclusion(t *testing.T) {
	const pkg = "golang.org/x/crypto/chacha20poly1305"
	vendored := golang.Function{Package: "vendor/" + pkg, Symbol: "vendor/" + pkg + ".New"}
	application := golang.Function{Package: pkg, Symbol: pkg + ".New"}
	target := types.GoCryptoTarget{Package: pkg, Reason: "review use", Reference: "DPTP-5284"}
	cases := []struct {
		name string
		bin  *golang.Binary
		want int
	}{
		{"nil binary", nil, 0},
		{"stdlib only", &golang.Binary{Functions: []golang.Function{vendored}, BuildInfo: moduleBuildInfo()}, 0},
		{"stdlib with x/crypto dependency", &golang.Binary{Functions: []golang.Function{vendored}, BuildInfo: moduleBuildInfo("golang.org/x/crypto")}, 0},
		{"application copy", &golang.Binary{Functions: []golang.Function{application}, BuildInfo: moduleBuildInfo("golang.org/x/crypto")}, 1},
		{"mixed copies", &golang.Binary{Functions: []golang.Function{vendored, application}, BuildInfo: moduleBuildInfo("golang.org/x/crypto")}, 1},
		{"no metadata", &golang.Binary{Functions: []golang.Function{vendored}}, 1},
		{"GOPATH metadata", &golang.Binary{Functions: []golang.Function{vendored}, BuildInfo: &buildinfo.BuildInfo{}}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			matches := MatchGoCryptoTargets(tc.bin, []types.GoCryptoTarget{target})
			if len(matches) != tc.want {
				t.Fatalf("matches = %+v, want %d", matches, tc.want)
			}
			if tc.name == "mixed copies" && (strings.Contains(matches[0], "vendor/") || !strings.Contains(matches[0], "review use (DPTP-5284)")) {
				t.Fatalf("application copy must remain reportable with its explanation: %+v", matches)
			}
		})
	}
	unknown := &golang.Binary{Functions: []golang.Function{{Package: "vendor/example.org/primitive", Symbol: "vendor/example.org/primitive.Key"}}, BuildInfo: moduleBuildInfo()}
	if matches := MatchGoCryptoTargets(unknown, []types.GoCryptoTarget{{Package: "example.org/primitive", Reason: "review use"}}); len(matches) != 1 {
		t.Fatalf("unknown vendor package must remain reportable: %+v", matches)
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

// A real module-mode TLS binary retains the toolchain's crypto copy. Excluding
// it must produce success rather than a warning (including with fail-on-warnings).
func TestScanGoCryptoTargetsStdlibVendored(t *testing.T) {
	dir := buildGoFixture(t, "1.26.0", "package main\nimport (\"crypto/tls\"; \"fmt\")\nfunc main() { fmt.Println(len(tls.CipherSuites())) }\n")
	targets := []types.GoCryptoTarget{
		{Package: "golang.org/x/crypto/chacha20poly1305", Reason: "review use", Reference: "DPTP-5284"},
	}
	bin, err := golang.ReadBinary(filepath.Join(dir, "tool"))
	if err != nil || bin == nil {
		t.Fatalf("read TLS fixture: %+v, %v", bin, err)
	}
	found := false
	for _, fn := range bin.Functions {
		if fn.Package == "vendor/golang.org/x/crypto/chacha20poly1305" {
			found = true
		}
	}
	if !found {
		t.Fatal("TLS fixture must actually retain stdlib-vendored crypto")
	}
	res := ScanGoCryptoTargets(dir, "/tool", targets)
	if res == nil || !res.IsSuccess() {
		t.Fatalf("stdlib-only targets must not emit a warning: %+v", res)
	}
}

// Module vendoring preserves application import paths while TLS uses GOROOT's
// vendor/ path, so an actual mixed binary must report only the application copy.
func TestScanGoCryptoTargetsMixedCopies(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": "module example.com/mixed\n\ngo 1.26.0\n\nrequire golang.org/x/crypto v0.60.0\n",
		"main.go": `package main
import (
 "crypto/tls"
 "fmt"
 "golang.org/x/crypto/chacha20poly1305"
)
func main() { fmt.Println(len(tls.CipherSuites()), chacha20poly1305.Probe()) }
`,
		"vendor/modules.txt": "# golang.org/x/crypto v0.60.0\n## explicit; go 1.26.0\ngolang.org/x/crypto/chacha20poly1305\n",
		"vendor/golang.org/x/crypto/chacha20poly1305/probe.go": `package chacha20poly1305
//go:noinline
func Probe() int { return 1 }
`,
	}
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("go", "build", "-mod=vendor", "-o", filepath.Join(dir, "tool"), ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=", "GOWORK=off")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build mixed fixture: %v\n%s", err, output)
	}
	targets := []types.GoCryptoTarget{{Package: "golang.org/x/crypto/chacha20poly1305", Reason: "review use"}}
	res := ScanGoCryptoTargets(dir, "/tool", targets)
	if res == nil || !res.IsLevel(types.Warning) {
		t.Fatalf("application copy must remain a warning: %+v", res)
	}
	msg := res.Error.Error.Error()
	if !strings.Contains(msg, "golang.org/x/crypto/chacha20poly1305.Probe") || strings.Contains(msg, "vendor/") {
		t.Fatalf("mixed binary must report only the application copy: %s", msg)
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

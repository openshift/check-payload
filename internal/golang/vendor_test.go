package golang

import (
	"debug/buildinfo"
	"runtime/debug"
	"testing"
)

func TestIsStdlibVendoredFunction(t *testing.T) {
	module := &Binary{BuildInfo: &buildinfo.BuildInfo{Main: debug.Module{Path: "example.com/tool"}}}
	mixed := &Binary{BuildInfo: &buildinfo.BuildInfo{Main: debug.Module{Path: "example.com/tool"}, Deps: []*debug.Module{{Path: "golang.org/x/crypto"}}}}
	for _, pkg := range []string{
		"chacha20", "chacha20poly1305", "cryptobyte", "cryptobyte/asn1", "hkdf", "internal/alias", "internal/poly1305",
	} {
		t.Run(pkg, func(t *testing.T) {
			fn := Function{Package: "vendor/golang.org/x/crypto/" + pkg}
			if !IsStdlibVendoredFunction(module, fn) || !IsStdlibVendoredFunction(mixed, fn) {
				t.Fatal("known GOROOT copy must be excluded, including in mixed binaries")
			}
			for _, bin := range []*Binary{nil, {}, {BuildInfo: &buildinfo.BuildInfo{}}} {
				if IsStdlibVendoredFunction(bin, fn) {
					t.Fatal("ambiguous origin must not be excluded")
				}
			}
		})
	}
	for _, pkg := range []string{
		"golang.org/x/crypto/chacha20poly1305", "vendor/golang.org/x/crypto/scrypt", "other/vendor/golang.org/x/crypto/chacha20poly1305", "vendor/example.org/primitive",
	} {
		if IsStdlibVendoredFunction(module, Function{Package: pkg}) {
			t.Fatalf("application or unknown package excluded: %s", pkg)
		}
	}
	// Single-file module builds may omit Main but retain dependency modules.
	depsOnly := &Binary{BuildInfo: &buildinfo.BuildInfo{Deps: []*debug.Module{{Path: "example.com/dependency"}}}}
	if !IsStdlibVendoredFunction(depsOnly, Function{Package: "vendor/golang.org/x/crypto/chacha20"}) {
		t.Fatal("dependency module metadata establishes module mode")
	}
}

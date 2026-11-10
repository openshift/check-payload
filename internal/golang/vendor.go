package golang

import "strings"

// xCryptoModule is the module path whose presence in a binary's module graph
// means the component itself can contribute golang.org/x/crypto packages.
const xCryptoModule = "golang.org/x/crypto"

// stdlibVendorPackages lists the packages the Go toolchain vendors under
// GOROOT/src/vendor and compiles with a vendor/ path prefix. The standard
// library links them: crypto/tls pulls in x/crypto/chacha20poly1305 and
// crypto/hpke, net/http pulls in x/net/idna, and so on. Module dependencies
// never use the prefix: module-mode builds compile them with their canonical
// import paths even when the module vendors its dependencies.
//
// The set was enumerated from go1.26.10 with:
//
//	find "$(go env GOROOT)/src/vendor" -name '*.go' ! -name '*_test.go' \
//	  | sed -e 's|.*src/vendor/||' -e 's|/[^/]*$||' | sort -u
//
// A future toolchain that vendors additional packages only makes
// IsStdlibVendoredBinary stricter (it classifies fewer binaries as
// toolchain-provided), never more permissive.
var stdlibVendorPackages = map[string]bool{
	"vendor/golang.org/x/crypto/chacha20":          true,
	"vendor/golang.org/x/crypto/chacha20poly1305":  true,
	"vendor/golang.org/x/crypto/cryptobyte":        true,
	"vendor/golang.org/x/crypto/cryptobyte/asn1":   true,
	"vendor/golang.org/x/crypto/internal/alias":    true,
	"vendor/golang.org/x/crypto/internal/poly1305": true,
	"vendor/golang.org/x/net/dns/dnsmessage":       true,
	"vendor/golang.org/x/net/http/httpguts":        true,
	"vendor/golang.org/x/net/http/httpproxy":       true,
	"vendor/golang.org/x/net/http2/hpack":          true,
	"vendor/golang.org/x/net/idna":                 true,
	"vendor/golang.org/x/net/lif":                  true,
	"vendor/golang.org/x/net/nettest":              true,
	"vendor/golang.org/x/sys/cpu":                  true,
	"vendor/golang.org/x/text/secure/bidirule":     true,
	"vendor/golang.org/x/text/transform":           true,
	"vendor/golang.org/x/text/unicode/bidi":        true,
	"vendor/golang.org/x/text/unicode/norm":        true,
}

// IsStdlibVendoredBinary reports whether vendor/-prefixed packages in the
// binary can only come from the toolchain's GOROOT vendor tree.
//
// The classification requires module build information: GOPATH-mode builds
// also compile component-vendored dependencies with a vendor/ prefix, and
// those are genuine component findings. It also requires the module graph
// not to require golang.org/x/crypto: a component that could contribute
// x/crypto packages of its own keeps its vendor/-prefixed matches in the
// component class, which is conservative but never silences a finding (such
// a binary already reports its unprefixed x/crypto functions when it links
// them).
func IsStdlibVendoredBinary(bin *Binary) bool {
	if bin == nil || bin.BuildInfo == nil {
		return false
	}
	bi := bin.BuildInfo
	if bi.Main.Path == "" && len(bi.Deps) == 0 {
		// GOPATH-mode build or stripped module metadata.
		return false
	}
	if bi.Main.Path == xCryptoModule {
		return false
	}
	for _, dep := range bi.Deps {
		if dep.Path == xCryptoModule {
			return false
		}
	}
	for _, fn := range bin.Functions {
		if strings.HasPrefix(fn.Package, "vendor/") && !stdlibVendorPackages[fn.Package] {
			return false
		}
	}
	return true
}

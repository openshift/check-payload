package golang

// stdlibVendorCryptoPackages contains the x/crypto packages compiled under
// GOROOT's vendor/ namespace. The package list is pinned to:
// https://github.com/golang/go/blob/9c70d511c4cf22ce4f4048d6c9f247f9074b3c87/src/vendor/modules.txt
// Unknown packages remain reportable until their provenance is reviewed.
var stdlibVendorCryptoPackages = map[string]bool{
	"vendor/golang.org/x/crypto/chacha20":          true,
	"vendor/golang.org/x/crypto/chacha20poly1305":  true,
	"vendor/golang.org/x/crypto/cryptobyte":        true,
	"vendor/golang.org/x/crypto/cryptobyte/asn1":   true,
	"vendor/golang.org/x/crypto/hkdf":              true,
	"vendor/golang.org/x/crypto/internal/alias":    true,
	"vendor/golang.org/x/crypto/internal/poly1305": true,
}

// IsStdlibVendoredFunction identifies a known GOROOT-vendored crypto function
// in a module-mode binary. Application dependencies use canonical import paths
// in module mode, including with -mod=vendor, so both copies can be distinguished
// even when the application also depends on x/crypto.
//
// Without module metadata the origin is ambiguous: GOPATH builds can give
// component-vendored packages the same vendor/ prefix. Preserve those findings.
func IsStdlibVendoredFunction(bin *Binary, fn Function) bool {
	if bin == nil || bin.BuildInfo == nil || !stdlibVendorCryptoPackages[fn.Package] {
		return false
	}
	return bin.BuildInfo.Main.Path != "" || len(bin.BuildInfo.Deps) > 0
}

package golang

import (
	"debug/buildinfo"
	"runtime/debug"
	"testing"
)

func TestIsStdlibVendoredBinary(t *testing.T) {
	vendored := []Function{
		{Package: "crypto/tls", Symbol: "crypto/tls.Dial"},
		{Package: "vendor/golang.org/x/crypto/chacha20poly1305", Symbol: "vendor/golang.org/x/crypto/chacha20poly1305.New"},
	}
	binary := func(functions []Function, bi *buildinfo.BuildInfo) *Binary {
		return &Binary{Functions: functions, BuildInfo: bi}
	}
	module := func(main string, deps ...string) *buildinfo.BuildInfo {
		bi := &buildinfo.BuildInfo{Main: debug.Module{Path: main}}
		for _, dep := range deps {
			bi.Deps = append(bi.Deps, &debug.Module{Path: dep})
		}
		return bi
	}
	cases := []struct {
		name string
		bin  *Binary
		want bool
	}{
		{"nil binary", nil, false},
		{"no build info", binary(vendored, nil), false},
		{"gopath mode has no module metadata", binary(vendored, &buildinfo.BuildInfo{}), false},
		{"module mode", binary(vendored, module("example.com/tool")), true},
		{"no vendored functions", binary([]Function{{Package: "fmt", Symbol: "fmt.Println"}}, module("example.com/tool")), true},
		{"x/crypto in the module graph", binary(vendored, module("example.com/tool", "golang.org/x/crypto")), false},
		{"main module is x/crypto", binary(vendored, module("golang.org/x/crypto")), false},
		{"component vendor tree", binary([]Function{
			{Package: "crypto/tls", Symbol: "crypto/tls.Dial"},
			{Package: "vendor/golang.org/x/crypto/chacha20poly1305", Symbol: "vendor/golang.org/x/crypto/chacha20poly1305.New"},
			{Package: "vendor/example.org/primitive", Symbol: "vendor/example.org/primitive.Key"},
		}, module("example.com/tool")), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsStdlibVendoredBinary(tc.bin); got != tc.want {
				t.Fatalf("IsStdlibVendoredBinary = %v, want %v", got, tc.want)
			}
		})
	}
}

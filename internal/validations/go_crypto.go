package validations

import (
	"debug/buildinfo"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/openshift/check-payload/internal/golang"
	"github.com/openshift/check-payload/internal/types"
)

// MatchGoCryptoTargets matches exact package names and optional exact symbols.
// Known stdlib-vendored crypto functions are excluded from the detector's scope.
// Other leading vendor/ prefixes are normalized; reported symbols are unchanged.
func MatchGoCryptoTargets(bin *golang.Binary, targets []types.GoCryptoTarget) []string {
	if bin == nil {
		return nil
	}
	var matches []string
	for _, fn := range bin.Functions {
		if golang.IsStdlibVendoredFunction(bin, fn) {
			continue
		}
		for _, target := range targets {
			if isPqcLens(target) {
				continue
			}
			if strings.TrimPrefix(fn.Package, "vendor/") != target.Package {
				continue
			}
			if target.Symbol != "" && strings.TrimPrefix(fn.Symbol, "vendor/") != target.Symbol {
				continue
			}
			matches = append(matches, explain(fmt.Sprintf("retained Go function %s", fn.Symbol), target))
			break
		}
	}
	return matches
}

// MatchGoDebugTargets matches GODEBUG values baked into the binary's build
// information. A setting absent from the build information keeps its
// toolchain default and is not reported. A build-time GODEBUG override wins
// over the DefaultGODEBUG module default, mirroring the runtime.
func MatchGoDebugTargets(bin *golang.Binary, targets []types.GoCryptoTarget) []string {
	if bin == nil || bin.BuildInfo == nil {
		return nil
	}
	defaults, overrides := goDebugValues(bin.BuildInfo)
	var matches []string
	for _, target := range targets {
		if !isPqcLens(target) {
			continue
		}
		source, value := "", ""
		if v, ok := overrides[target.Godebug]; ok {
			source, value = "GODEBUG", v
		} else if v, ok := defaults[target.Godebug]; ok {
			source, value = "DefaultGODEBUG", v
		} else {
			continue
		}
		if value != target.Disallow {
			continue
		}
		matches = append(matches, explain(fmt.Sprintf("%s %s=%s", source, target.Godebug, value), target))
	}
	return matches
}

// ScanGoCryptoTargets returns ordinary scanner warnings, independent of FIPS
// build validation. Known stdlib-vendored crypto is out of scope; excluding it
// is not a claim that its runtime paths are FIPS-approved or unreachable.
func ScanGoCryptoTargets(root, innerPath string, targets []types.GoCryptoTarget) *types.ScanResult {
	res := types.NewScanResult().SetPath(innerPath)
	bin, err := golang.ReadBinary(filepath.Join(root, innerPath))
	if err != nil {
		return res.SetValidationError(types.NewValidationError(fmt.Errorf("go crypto target detection incomplete: %w", err)).SetWarning())
	}
	if bin == nil {
		return nil
	}
	matches := MatchGoCryptoTargets(bin, targets)
	godebug := MatchGoDebugTargets(bin, targets)
	if len(matches)+len(godebug) == 0 {
		return res.Success()
	}
	message := "go crypto target evidence (requires review): " + strings.Join(append(matches, godebug...), "; ")
	return res.SetValidationError(types.NewValidationError(errors.New(message)).SetWarning())
}

// isPqcLens reports whether the target selects baked GODEBUG values instead
// of retained functions.
func isPqcLens(target types.GoCryptoTarget) bool {
	return target.Lens == "pqc"
}

// explain appends the configured reason and reference to a finding.
func explain(finding string, target types.GoCryptoTarget) string {
	message := finding + ": " + target.Reason
	if target.Reference != "" {
		message += " (" + target.Reference + ")"
	}
	return message
}

// goDebugValues splits the baked-in GODEBUG settings into module defaults
// and build-time overrides.
func goDebugValues(bi *buildinfo.BuildInfo) (defaults, overrides map[string]string) {
	defaults, overrides = map[string]string{}, map[string]string{}
	for _, bs := range bi.Settings {
		var into map[string]string
		switch bs.Key {
		case "DefaultGODEBUG":
			into = defaults
		case "GODEBUG":
			into = overrides
		default:
			continue
		}
		for _, kv := range strings.Split(bs.Value, ",") {
			if key, value, found := strings.Cut(strings.TrimSpace(kv), "="); found {
				into[key] = value
			}
		}
	}
	return defaults, overrides
}

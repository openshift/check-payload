package validations

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/openshift/check-payload/internal/types"
)

// CryptoPolicyConfigPath is the canonical file where crypto-policies records
// the active profile (e.g. "DEFAULT:PQ").
const CryptoPolicyConfigPath = "/etc/crypto-policies/config"

// rhelReleaseRE extracts the RHEL major version from the release file.
var rhelReleaseRE = regexp.MustCompile(`^Red Hat Enterprise Linux release (\d+)\.`)

// ValidateCryptoProfile confirms that the image's crypto-policy profile
// matches the requirement configured for its RHEL major version (e.g.
// DEFAULT:PQ on RHEL 9, DEFAULT on RHEL 10). The second return value reports
// whether a requirement applied: non-RHEL images and majors without a
// configured entry are skipped (checked=false) and produce no result; the
// OS phase reports distribution problems of its own.
func ValidateCryptoProfile(cfg *types.Config, mountPath string) (*types.ValidationError, bool) {
	releasePath, err := GetTargetPath(mountPath)
	if err != nil {
		return nil, false // release file problems are reported by the OS phase
	}
	release, err := os.ReadFile(releasePath)
	if err != nil {
		return nil, false
	}
	m := rhelReleaseRE.FindSubmatch(release)
	if m == nil {
		return nil, false // not RHEL; the OS phase reports uncertified distributions
	}
	major, err := strconv.Atoi(string(m[1]))
	if err != nil {
		return nil, false
	}
	req := findCryptoProfileRequirement(cfg.GetCryptoProfileRequirements(), major)
	if req == nil {
		return nil, false
	}

	profile, err := readCryptoPolicyProfile(mountPath)
	if err != nil {
		return types.NewValidationError(fmt.Errorf("%w: %v", types.ErrCryptoPolicyFileMissing, CryptoPolicyConfigPath)).SetWarning(), true
	}
	if profile != req.Profile {
		ve := types.NewValidationError(fmt.Errorf("%w: profile %q found, %q required on RHEL %d", types.ErrCryptoProfileInvalid, profile, req.Profile, major))
		if req.Warning {
			ve.SetWarning()
		}
		return ve, true
	}
	return nil, true
}

func findCryptoProfileRequirement(requirements []types.CryptoProfileRequirement, major int) *types.CryptoProfileRequirement {
	for i := range requirements {
		if requirements[i].RhelMajor == major {
			return &requirements[i]
		}
	}
	return nil
}

// readCryptoPolicyProfile reads the active crypto-policy profile from the
// image, e.g. "DEFAULT" or "DEFAULT:PQ".
func readCryptoPolicyProfile(mountPath string) (string, error) {
	f, err := os.ReadFile(filepath.Join(mountPath, CryptoPolicyConfigPath))
	if err != nil {
		return "", err
	}
	profile := strings.TrimSpace(string(f))
	if profile == "" {
		return "", fmt.Errorf("%v is an empty file", CryptoPolicyConfigPath)
	}
	// Only the first line names the profile; the rest is comments.
	if i := strings.IndexByte(profile, '\n'); i != -1 {
		profile = strings.TrimSpace(profile[:i])
	}
	return profile, nil
}

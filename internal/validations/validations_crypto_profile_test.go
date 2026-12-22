package validations

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/openshift/check-payload/internal/types"
)

func TestValidateCryptoProfile(t *testing.T) {
	reqs := []types.CryptoProfileRequirement{
		{RhelMajor: 9, Profile: "DEFAULT:PQ"},
		{RhelMajor: 10, Profile: "DEFAULT"},
	}

	cfgWith := func(requirements []types.CryptoProfileRequirement) *types.Config {
		return &types.Config{
			ConfigFile: types.ConfigFile{
				CryptoProfileRequirements: requirements,
			},
		}
	}

	writeFile := func(t *testing.T, root, rel, content string) {
		t.Helper()
		dir := filepath.Join(root, filepath.Dir(rel))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, rel), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	tests := []struct {
		name        string
		requirement *types.CryptoProfileRequirement
		release     string
		policy      string
		wantErr     error
		wantWarning bool
		skipped     bool
	}{
		{
			name:    "rhel9 with DEFAULT:PQ passes",
			release: "Red Hat Enterprise Linux release 9.8 (Plow)",
			policy:  "DEFAULT:PQ",
		},
		{
			name:    "rhel9 with DEFAULT fails",
			release: "Red Hat Enterprise Linux release 9.8 (Plow)",
			policy:  "DEFAULT",
			wantErr: types.ErrCryptoProfileInvalid,
		},
		{
			name:        "rhel9 with DEFAULT fails as warning when configured",
			requirement: &types.CryptoProfileRequirement{RhelMajor: 9, Profile: "DEFAULT:PQ", Warning: true},
			release:     "Red Hat Enterprise Linux release 9.8 (Plow)",
			policy:      "DEFAULT",
			wantErr:     types.ErrCryptoProfileInvalid,
			wantWarning: true,
		},
		{
			name:    "rhel10 with DEFAULT passes",
			release: "Red Hat Enterprise Linux release 10.2 (Coughlan)",
			policy:  "DEFAULT",
		},
		{
			name:    "rhel10 with DEFAULT:PQ fails",
			release: "Red Hat Enterprise Linux release 10.2 (Coughlan)",
			policy:  "DEFAULT:PQ",
			wantErr: types.ErrCryptoProfileInvalid,
		},
		{
			name:        "missing crypto-policies config warns",
			release:     "Red Hat Enterprise Linux release 9.8 (Plow)",
			wantErr:     types.ErrCryptoPolicyFileMissing,
			wantWarning: true,
		},
		{
			name:    "rhel8 has no requirement and is skipped",
			release: "Red Hat Enterprise Linux release 8.10 (Ootpa)",
			policy:  "DEFAULT",
			skipped: true,
		},
		{
			name:    "non-rhel is skipped",
			release: "Fedora release 42 (Adams)",
			policy:  "DEFAULT",
			skipped: true,
		},
		{
			name:    "trailing newline and comments in policy file",
			release: "Red Hat Enterprise Linux release 9.8 (Plow)",
			policy:  "DEFAULT:PQ\n# comment\n",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, root, "etc/redhat-release", tc.release+"\n")
			if tc.policy != "" {
				writeFile(t, root, "etc/crypto-policies/config", tc.policy)
			}

			requirements := reqs
			if tc.requirement != nil {
				requirements = []types.CryptoProfileRequirement{*tc.requirement}
			}
			ve, checked := ValidateCryptoProfile(cfgWith(requirements), root)

			if tc.skipped {
				if ve != nil || checked {
					t.Fatalf("expected skip, got ve=%v checked=%v", ve, checked)
				}
				return
			}
			if !checked {
				t.Fatal("expected the check to apply, got skipped")
			}
			if tc.wantErr == nil {
				if ve != nil {
					t.Fatalf("expected no error, got %v", ve.GetError())
				}
				return
			}
			if ve == nil {
				t.Fatalf("expected error %v, got nil", tc.wantErr)
			}
			if !errors.Is(ve.GetError(), tc.wantErr) {
				t.Errorf("expected error %v, got %v", tc.wantErr, ve.GetError())
			}
			if gotWarning := ve.Level == types.Warning; gotWarning != tc.wantWarning {
				t.Errorf("expected warning=%v, got level %v", tc.wantWarning, ve.Level)
			}
		})
	}
}

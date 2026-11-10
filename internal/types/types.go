package types

import (
	"regexp"
	"time"

	"github.com/Masterminds/semver/v3"
	v1 "github.com/openshift/api/image/v1"
	corev1 "k8s.io/api/core/v1"
)

var leadingSemverRE = regexp.MustCompile(`^v?(\d+\.\d+\.\d+)`)

// VersionInRange checks installed version against optional min/max bounds.
func VersionInRange(installed, minVersion, maxVersion string) (atLeast, atMost bool) {
	sv := leadingSemverRE.FindString(installed)
	if sv == "" {
		return false, false
	}
	v, err := semver.NewVersion(sv)
	if err != nil {
		return false, false
	}
	atLeast = true
	if minVersion != "" {
		c, err := semver.NewConstraint(">= " + minVersion)
		atLeast = err == nil && c.Check(v)
	}
	atMost = true
	if maxVersion != "" {
		c, err := semver.NewConstraint("<= " + maxVersion)
		atMost = err == nil && c.Check(v)
	}
	return atLeast, atMost
}

type Config struct {
	DetectGoCrypto          bool          `json:"detect_go_crypto"`
	Components              []string      `json:"components"`
	FailOnWarnings          bool          `json:"fail_on_warnings"`
	FilterFile              string        `json:"filter_file"`
	FromFile                string        `json:"from_file"`
	FromURL                 string        `json:"from_url"`
	InsecurePull            bool          `json:"insecure_pull"`
	Limit                   int           `json:"limit"`
	LocalTag                string        `json:"local_tag"`
	ContainerImageComponent string        `json:"container_image_component"`
	ContainerImage          string        `json:"container_image"`
	OutputFile              string        `json:"output_file"`
	OutputFormat            string        `json:"output_format"`
	Parallelism             int           `json:"parallelism"`
	Java                    bool          `json:"java"`
	PrintExceptions         bool          `json:"print_exceptions"`
	PullSecret              string        `json:"pull_secret"`
	TimeLimit               time.Duration `json:"time_limit"`
	Verbose                 bool          `json:"verbose"`
	UseRPMScan              bool          `json:"use_rpm_scan"`

	ConfigFile
}

// ConfigFile is a part of Config. It contains fields that can be set via a
// configuration files.
type ConfigFile struct {
	GoCryptoTargets        []GoCryptoTarget `json:"go_crypto_targets" toml:"go_crypto_targets"`
	FilterFiles            []string         `json:"filter_files" toml:"filter_files"`
	FilterDirs             []string         `json:"filter_dirs" toml:"filter_dirs"`
	FilterImages           []string         `json:"filter_images" toml:"filter_images"`
	JavaDisabledAlgorithms []string         `json:"java_fips_disabled_algorithms" toml:"java_fips_disabled_algorithms"`
	CertifiedDistributions []string         `json:"certified_distributions" toml:"certified_distributions"`
	RustDeniedCrypto       []string         `json:"rust_denied_crypto" toml:"rust_denied_crypto"`

	FIPSCertifiedModules []FipsModule `json:"fips_certified_modules" toml:"fips_certified_modules"`

	PayloadIgnores map[string]IgnoreLists `toml:"payload"`
	TagIgnores     map[string]IgnoreLists `toml:"tag"`
	RPMIgnores     map[string]IgnoreLists `toml:"rpm"`
	ErrIgnores     ErrIgnoreList          `json:"ignore" toml:"ignore"`
}

type ErrIgnore struct {
	Error KnownError `toml:"error"`
	Files []string   `toml:"files"`
	Dirs  []string   `toml:"dirs"`
	// `Tags` is only useful for ignoring certified distributions by
	// component tag. It is not factored into consideration when evaluating
	// binaries, which should continue using `Files` and `Dirs`.
	Tags []string `toml:"tags"`
}

type ErrIgnoreList []ErrIgnore

type IgnoreLists struct {
	FilterFiles []string      `json:"filter_files" toml:"filter_files"`
	FilterDirs  []string      `json:"filter_dirs" toml:"filter_dirs"`
	ErrIgnores  ErrIgnoreList `json:"ignore" toml:"ignore"`
}

type ArtifactPod struct {
	APIVersion string       `json:"apiVersion"`
	Items      []corev1.Pod `json:"items"`
}

// FipsModule maps a crypto stack to its FIPS-certified artifact and version requirements.
// ArtifactSource: "image" (default) = RPM/file in container, "binary" = embedded in binary.
type FipsModule struct {
	Module                      string   `json:"module" toml:"module"`
	ArtifactSource              string   `json:"artifact_source,omitempty" toml:"artifact_source"`
	CertifiedArtifact           string   `json:"certified_artifact,omitempty" toml:"certified_artifact"`
	CertifiedArtifactMinVersion string   `json:"certified_artifact_min_version,omitempty" toml:"certified_artifact_min_version"`
	CertifiedArtifactMaxVersion string   `json:"certified_artifact_max_version,omitempty" toml:"certified_artifact_max_version"`
	CertifiedArtifactPaths      []string `json:"certified_artifact_paths,omitempty" toml:"certified_artifact_paths"`
}

func (m FipsModule) IsBinarySource() bool {
	return m.ArtifactSource == "binary"
}

type ScanResult struct {
	Component   *OpenshiftComponent
	Tag         *v1.TagReference
	RPM         string
	Path        string
	Skip        bool
	Error       *ValidationError
	ModulesUsed []string
}

type ScanResults struct {
	Items []*ScanResult
}

type OpenshiftComponent struct {
	Component           string `json:"component"`
	SourceLocation      string `json:"source_location"`
	MaintainerComponent string `json:"maintainer_component"`
	IsBundle            bool   `json:"is_bundle"`
}

type JavaComponent struct {
	Entrypoint []string
	Cmd        []string
	WorkingDir string
}

type OSInfo struct {
	Certified bool
	Error     *ValidationError
	Path      string
}

type ValidationError struct {
	Level ErrorLevel
	Error error
}

type ErrorLevel int64

const (
	Error ErrorLevel = iota
	Warning
)

func NewValidationError(err error) *ValidationError {
	if err == nil {
		return nil
	}
	return &ValidationError{Error: err, Level: Error}
}

func (ve *ValidationError) GetError() error {
	return ve.Error
}

func (ve *ValidationError) SetWarning() *ValidationError {
	ve.Level = Warning
	return ve
}

func (ve *ValidationError) IsError() bool {
	return ve.Error != nil && !ve.IsWarning()
}

func (ve *ValidationError) IsWarning() bool {
	return ve.Level == Warning
}

// GoCryptoTarget selects retained Go functions (FIPS lens) or a baked-in
// GODEBUG value (PQC lens). Reason and Reference explain why a match
// warrants human review.
type GoCryptoTarget struct {
	Package   string `json:"package" toml:"package"`
	Symbol    string `json:"symbol,omitempty" toml:"symbol"`
	Lens      string `json:"lens,omitempty" toml:"lens"`
	Godebug   string `json:"godebug,omitempty" toml:"godebug"`
	Disallow  string `json:"disallow,omitempty" toml:"disallow"`
	Reason    string `json:"reason" toml:"reason"`
	Reference string `json:"reference,omitempty" toml:"reference"`
}

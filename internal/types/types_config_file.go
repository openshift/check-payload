package types

import (
	"fmt"
	"path/filepath"
	"strings"

	"go.uber.org/multierr"
)

// Validate validates the configuration. Currently it checks that
// all the file and directory paths are absolute and clean, and that
// there are no overlaps between each entry files and dirs.
// It returns errors and warnings; errors are considered fatal,
// while warnings are more like FYI.
func (c *ConfigFile) Validate() (err, warn error) {
	validateFileList("filter_files", &err, c.FilterFiles)
	validateFileList("filter_dirs", &err, c.FilterDirs)
	validateOverlaps("filter_", &warn, c.FilterFiles, c.FilterDirs)

	validateFIPSCertifiedModules(&err, c.FIPSCertifiedModules)
	for i, r := range c.CryptoProfileRequirements {
		if r.RhelMajor <= 0 || r.Profile == "" {
			multierr.AppendInto(&err, fmt.Errorf("crypto_profile_requirements[%d] requires rhel_major and profile", i))
		}
	}

	validateIgnoreLists("payload", &err, &warn, c.PayloadIgnores)
	validateIgnoreLists("tag", &err, &warn, c.TagIgnores)
	validateIgnoreLists("rpm", &err, &warn, c.RPMIgnores)

	validateErrIgnores("[[ignore]]", &err, &warn, c.ErrIgnores)

	return
}

type errBadPath struct {
	Listname  string
	Path      string
	CleanPath string
}

func (e *errBadPath) Error() string {
	return `config entry ` + e.Listname + ` contains unclean path "` + e.Path + `" (should have been "` + e.CleanPath + `")`
}

type errNAbsPath struct {
	Listname string
	Path     string
}

func (e *errNAbsPath) Error() string {
	return `config entry ` + e.Listname + ` contains non-absolute path "` + e.Path + `"`
}

type errOverlap struct {
	Listname string
	Path     string
	By       string
}

func (e *errOverlap) Error() string {
	return `config entry ` + e.Listname + ` contains a redundant path "` + e.Path + `", overlapped by "` + e.By + `"`
}

type errEmpty struct {
	Listname string
	What     string
}

func (e *errEmpty) Error() string {
	return `config entry ` + e.Listname + ` has no ` + e.What + ` set`
}

type errInvalidFIPSModule struct {
	Index int
	Field string
}

func (e *errInvalidFIPSModule) Error() string {
	return fmt.Sprintf("fips_certified_modules[%d] has empty %s", e.Index, e.Field)
}

func validateFIPSCertifiedModules(perr *error, modules []FipsModule) {
	for i, m := range modules {
		if m.Module == "" {
			multierr.AppendInto(perr, &errInvalidFIPSModule{Index: i, Field: "module"})
		}
		if m.ArtifactSource != "" && m.ArtifactSource != "image" && m.ArtifactSource != "binary" {
			multierr.AppendInto(perr, &errInvalidFIPSModule{Index: i, Field: `artifact_source (must be "image" or "binary")`})
		}
		if m.ArtifactSource != "binary" && m.CertifiedArtifact == "" {
			multierr.AppendInto(perr, &errInvalidFIPSModule{Index: i, Field: "certified_artifact"})
		}
	}
}

// validateFileList checks that the paths in the list are clean and absolute.
func validateFileList(listname string, perr *error, list []string) {
	for _, f := range list {
		cf := filepath.Clean(f)
		if f != cf {
			multierr.AppendInto(perr, &errBadPath{listname, f, cf})
		}
		if f[0] != '/' {
			multierr.AppendInto(perr, &errNAbsPath{listname, f})
		}
	}
}

func validateIgnoreLists(listname string, perr, pwarn *error, list map[string]IgnoreLists) {
	for k, v := range list {
		prefix := "[" + listname + "." + k
		validateFileList(prefix+"].filter_files", perr, v.FilterFiles)
		validateFileList(prefix+"].filter_dirs", perr, v.FilterDirs)
		validateOverlaps(prefix+"].filter_", pwarn, v.FilterFiles, v.FilterDirs)
		validateErrIgnores("["+prefix+".ignore]]", perr, pwarn, v.ErrIgnores)
	}
}

func validateErrIgnores(section string, perr, pwarn *error, l ErrIgnoreList) {
	for _, v := range l {
		// Make sure error is set.
		if v.Error.Str == "" {
			multierr.AppendInto(perr, &errEmpty{section, "error="})
		}
		// Make sure files/dirs/tags are not empty.
		if len(v.Files)+len(v.Dirs)+len(v.Tags) == 0 {
			multierr.AppendInto(perr, &errEmpty{section, "files= nor dirs= nor tags="})
		}
		prefix := section + ".error=" + v.Error.Str
		validateFileList(prefix+".files", perr, v.Files)
		validateFileList(prefix+".dirs", perr, v.Dirs)
		validateOverlaps(prefix+".", pwarn, v.Files, v.Dirs)
	}
}

func validateOverlaps(listname string, perr *error, files, dirs []string) {
	// First, check that dirs do not overlap.
	for i := range dirs {
		for j := range dirs {
			if i == j {
				continue
			}
			if strings.HasPrefix(dirs[i], dirs[j]+"/") {
				multierr.AppendInto(perr, &errOverlap{listname + "dirs", dirs[i], dirs[j]})
			}
		}
	}
	// Now, check that files do not overlap with any dirs.
	for i := range files {
		for j := range dirs {
			if strings.HasPrefix(files[i], dirs[j]+"/") {
				multierr.AppendInto(perr, &errOverlap{listname + "files", files[i], dirs[j]})
			}
		}
	}
}

// ApplyRustDeniedFloor unions floor into RustDeniedCrypto so an explicit
// --config augments the shipped denylist instead of silently replacing it.
func (c *ConfigFile) ApplyRustDeniedFloor(floor []string) {
	for _, crate := range floor {
		if !contains(c.RustDeniedCrypto, crate) {
			c.RustDeniedCrypto = append(c.RustDeniedCrypto, crate)
		}
	}
}

func (c *ConfigFile) Add(add *ConfigFile) error {
	var err error

	c.FilterFiles = appendUniq("filter_files", &err, c.FilterFiles, add.FilterFiles)
	c.FilterDirs = appendUniq("filter_dirs", &err, c.FilterDirs, add.FilterDirs)
	c.FilterImages = appendUniq("filter_images", &err, c.FilterImages, add.FilterImages)
	c.CertifiedDistributions = appendUniq("certified_distributions", &err, c.CertifiedDistributions, add.CertifiedDistributions)
	c.RustDeniedCrypto = appendUniq("rust_denied_crypto", &err, c.RustDeniedCrypto, add.RustDeniedCrypto)

	c.FIPSCertifiedModules = mergeFIPSModules(c.FIPSCertifiedModules, add.FIPSCertifiedModules)

	c.CryptoProfileRequirements = mergeCryptoProfileRequirements(c.CryptoProfileRequirements, add.CryptoProfileRequirements)

	c.PayloadIgnores = mergeLists("payload", &err, c.PayloadIgnores, add.PayloadIgnores)
	c.TagIgnores = mergeLists("tag", &err, c.TagIgnores, add.TagIgnores)
	c.RPMIgnores = mergeLists("rpm", &err, c.RPMIgnores, add.RPMIgnores)

	c.ErrIgnores = mergeErrIgnoreLists("[[ignore]]", &err, c.ErrIgnores, add.ErrIgnores)

	return err
}

func fipsModuleKey(m FipsModule) string {
	return m.Module + "\x00" + m.CertifiedArtifact
}

func mergeFIPSModules(main, add []FipsModule) []FipsModule {
	if len(add) == 0 {
		return main
	}
	seen := make(map[string]bool, len(main))
	for _, m := range main {
		seen[fipsModuleKey(m)] = true
	}
	for _, m := range add {
		if !seen[fipsModuleKey(m)] {
			main = append(main, m)
			seen[fipsModuleKey(m)] = true
		}
	}
	return main
}

// mergeCryptoProfileRequirements merges add into main keyed on rhel_major.
// A versioned config overrides a main-config entry for the same major.
func mergeCryptoProfileRequirements(main, add []CryptoProfileRequirement) []CryptoProfileRequirement {
	if len(add) == 0 {
		return main
	}
	for _, a := range add {
		replaced := false
		for i := range main {
			if main[i].RhelMajor == a.RhelMajor {
				main[i] = a
				replaced = true
				break
			}
		}
		if !replaced {
			main = append(main, a)
		}
	}
	return main
}

type errDup struct {
	Listname string
	Dup      string
}

func (e *errDup) Error() string {
	return "main config " + e.Listname + " already contains " + e.Dup
}

func contains(list []string, elem string) bool {
	for _, e := range list {
		if e == elem {
			return true
		}
	}
	return false
}

func appendUniq(listname string, perr *error, main, add []string) []string {
	for _, a := range add {
		if contains(main, a) {
			multierr.AppendInto(perr, &errDup{listname, a})
			continue
		}
		main = append(main, a)
	}

	return main
}

func mergeLists(name string, perr *error, main, add map[string]IgnoreLists) map[string]IgnoreLists {
	if main == nil {
		return add
	}

	for k, v := range add {
		if l, ok := main[k]; ok {
			keyname := "[" + name + "." + k
			l.FilterFiles = appendUniq(keyname+"].filter_files", perr, l.FilterFiles, v.FilterFiles)
			l.FilterDirs = appendUniq(keyname+"].filter_dirs", perr, l.FilterDirs, v.FilterDirs)
			l.ErrIgnores = mergeErrIgnoreLists("["+keyname+".ignore]]", perr, l.ErrIgnores, v.ErrIgnores)
			main[k] = l
		} else {
			main[k] = v
		}
	}
	return main
}

func mergeErrIgnoreLists(name string, perr *error, main, add ErrIgnoreList) ErrIgnoreList {
	if len(main) == 0 {
		return add
	}

	for _, a := range add {
		// See if the error is already in the list.
		var found *ErrIgnore
		for i := range main {
			if main[i].Error.Str == a.Error.Str {
				found = &main[i]
				break
			}
		}
		if found == nil {
			// Error not found, so append to the end of the list.
			main = append(main, a)
			continue
		}
		// Item with the error found, add new files/dirs to the existing entry.
		prefix := name + ".error=" + a.Error.Str
		found.Files = appendUniq(prefix+".files", perr, found.Files, a.Files)
		found.Dirs = appendUniq(prefix+".dirs", perr, found.Dirs, a.Dirs)
	}

	return main
}

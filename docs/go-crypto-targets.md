# Retained Go crypto target detection

Use `scan --detect-go-crypto` to look for configured crypto evidence in shipped
Go executables: retained function/package identities, and GODEBUG values baked
in at build time. This supplements source/dependency scanners: it can
show that a flagged function survived linking. It does not perform source
analysis, construct a CBOM or certify FIPS compliance.

```sh
check-payload scan --detect-go-crypto image --spec IMAGE_PULL_SPEC
check-payload scan --detect-go-crypto payload --spec RELEASE_PULL_SPEC
check-payload scan --detect-go-crypto local --path UNPACKED_IMAGE
```

The detector runs in the existing directory-walk scanner for image, payload,
local and `node --walk-scan` inputs. It is disabled by default. RPM-only scanning
is not supported with this flag. The existing FIPS build checks still run and
retain their existing exit behavior.

## Configuration

Targets live in the existing TOML configuration and can be selected with
`--config` and supplemented with `--config-for-version` like other settings.
The initial list is deliberately small and requires review before rollout; it
is not a complete list of problematic crypto.

Every target selects a `lens`: what kind of evidence it looks for. The `fips`
lens (the default when `lens` is omitted) selects retained functions. The
`pqc` lens selects GODEBUG values baked into the binary at build time.

```toml
[[go_crypto_targets]]
lens = "fips"
package = "golang.org/x/crypto/sha3"
symbol = "golang.org/x/crypto/sha3.NewLegacyKeccak256"
reason = "Legacy Keccak requires review of security use."
reference = "https://redhat.atlassian.net/browse/DPTP-5284"

[[go_crypto_targets]]
lens = "pqc"
godebug = "tlssecpmlkem"
disallow = "0"
reason = "SecP256r1MLKEM768/SecP384r1MLKEM1024 hybrid key exchange groups are excluded."
reference = "https://issues.redhat.com/browse/OCPSTRAT-3446"
```

### FIPS lens: retained functions

`package` matches exactly. Optional `symbol` matches an exact full runtime
function name, including any receiver or compiler suffix. Omitting it matches
all retained functions in the package, including initialization; a package
match does not establish primitive execution. Subpackages do not match a parent
package selector. There are no regexes, glob patterns, version predicates or
classification rules. `reason` is required; `reference` is optional. For
example, the same selectors work for `example.org/primitive`; extraction has no
hardcoded x/crypto filter.

Only a leading `vendor/` prefix is normalized for matching standard-library
vendored packages. Output preserves the full original symbol to distinguish it
from a module dependency. If targets overlap, the first matching explanation is
reported for each function.

### PQC lens: baked GODEBUG values

Some post-quantum migration posture is decided at build time, not by retained
code. Go resolves GODEBUG defaults from the main module's `go` directive: a
module older than the release that turned a feature on keeps it disabled, and
that decision is recorded in the binary's build information as
`DefaultGODEBUG=<key>=0`. A `//go:debug` directive in the main package records
a build-time `GODEBUG` override instead.

The `pqc` lens reports a target when the setting is present with the
configured `disallow` value. `godebug` and `disallow` are required; `package`
and `symbol` are invalid in this lens. A setting absent from the build
information keeps its toolchain default and is not reported. A build-time
`GODEBUG` override wins over the module default, mirroring the runtime.

For example, `tlssecpmlkem` gates the SecP256r1MLKEM768/SecP384r1MLKEM1024
hybrid key exchange groups and `tlsmlkem` gates X25519MLKEM768. Modules with a
`go` directive below the release that enabled each group record `=0`, and the
excluded groups cannot be re-added through API preferences. Remediation is a
`//go:debug` directive or a newer `go` directive, then rebuilding.

## Classification: component-owned versus toolchain-provided

The Go toolchain vendors a small set of golang.org/x packages under
`GOROOT/src/vendor` and compiles them with a `vendor/` path prefix. Any binary
that links the standard library's `crypto/tls` retains
`vendor/golang.org/x/crypto/chacha20poly1305`, for example, no matter what the
component itself imports.

The detector distinguishes those matches. A vendor-prefixed match is labeled
`(toolchain stdlib-vendored)` and reported in a separate
`(toolchain-provided)` segment when all of the following hold:

- the binary has module build information (module-mode build),
- the module graph does not require `golang.org/x/crypto`, and
- every vendor-prefixed package in the binary belongs to the toolchain's
  vendor set.

Otherwise matches are component-owned and reported as `(requires review)`,
together with any PQC-lens finding. Both classes are visible warning rows; the
label only attributes the code, it never suppresses a finding. The distinction
matters because the runtime guard for stdlib-vendored code (for example the
`fips140` mode of `crypto/tls`) is owned by the toolchain and can regress
independently of any component.

The classification is deliberately conservative:

- GOPATH-mode builds also compile component-vendored dependencies with a
  `vendor/` prefix, and those binaries lack module metadata, so they are never
  classified as toolchain-provided.
- A binary whose module graph includes `golang.org/x/crypto` keeps its
  vendor-prefixed matches component-owned; such a binary already reports its
  unprefixed x/crypto functions when it links them.

## Results and coverage

Matches appear as ordinary scanner warning rows with binary path, image/tag,
component, retained symbol (or GODEBUG key) and configured
explanation/reference. A row is either component-owned evidence marked
`go crypto target evidence (requires review)` or toolchain-attributed evidence
marked `go crypto target evidence (toolchain-provided)`; one row is emitted per
binary, with multiple findings joined in the message. Successfully
parsed Go executables with no matches get a success row. Failures to read Go
metadata are warnings describing incomplete detection. Unrelated files are
skipped. Detection is independent of FIPS build validation, so it still reports
matches when a separate build check fails.

Matches are review evidence rather than failures by default. Existing
`--fail-on-warnings` makes these warnings fail the scan too. Do not enable that
flag for a report-only pilot. Other existing validation failures and traversal
errors can still fail the command.

Ordinary stripped Go ELF binaries are supported through runtime function tables;
debug symbol tables are unnecessary. Go Mach-O executables and gzip-transported
executables are also examined without requiring execute permission. Gzip
expansion is limited to 512 MiB per file. Traversal does not follow symlinks.
The scanner honors existing file/directory/component filters. In particular,
the default `/usr/share/openshift` directory filter excludes installer artifacts:
use a reviewed `--config` file that omits that filter when collecting them.
RPM-only scans, Windows executables, obfuscated binaries and formats without
readable Go metadata are outside this detector's coverage.

A retained function is not proof it executes, is used for security, runs in
FIPS mode or lacks a runtime guard. A no-match result is not proof of absence:
fully inlined code may have no separate retained function, metadata can be
removed, selectors can be incomplete, and filters may exclude artifacts. This
detector does not infer algorithm negotiation, exceptions or compliance classes.

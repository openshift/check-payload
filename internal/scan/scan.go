package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/openshift/check-payload/internal/podman"
	"github.com/openshift/check-payload/internal/types"
	"github.com/openshift/check-payload/internal/validations"

	v1 "github.com/openshift/api/image/v1"
	"github.com/openshift/oc/pkg/cli/admin/release"
	"go.uber.org/multierr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/klog/v2"
)

type Request struct {
	Tag *v1.TagReference
}

type Result struct {
	Tag     *v1.TagReference
	Results *types.ScanResults
}

func ValidateApplicationDependencies(apps []string) error {
	var multiErr error

	for _, app := range apps {
		if _, err := exec.LookPath(app); err != nil {
			multierr.AppendInto(&multiErr, err)
		}
	}

	return multiErr
}

func RunOperatorScan(ctx context.Context, cfg *types.Config) []*types.ScanResults {
	validations.SetRustDeniedCrypto(cfg.RustDeniedCrypto)
	validations.SetRustCertifiedModules(cfg.GetFIPSCertifiedModules())
	tag := &v1.TagReference{
		From: &corev1.ObjectReference{
			Name: cfg.ContainerImage,
		},
	}
	return []*types.ScanResults{validateTag(ctx, tag, cfg)}
}

func RunPayloadScan(ctx context.Context, cfg *types.Config) ([]*types.ScanResults, error) {
	validations.SetRustDeniedCrypto(cfg.RustDeniedCrypto)
	validations.SetRustCertifiedModules(cfg.GetFIPSCertifiedModules())
	var runs []*types.ScanResults

	payload, err := GetPayload(cfg)
	if err != nil {
		return nil, fmt.Errorf("could not get pods from payload: %w", err)
	}

	parallelism := cfg.Parallelism
	limit := cfg.Limit

	tx := make(chan *Request, parallelism)
	rx := make(chan *Result, parallelism)
	var wgThreads sync.WaitGroup
	var wgRx sync.WaitGroup

	wgThreads.Add(cfg.Parallelism)
	for i := 0; i < parallelism; i++ {
		go func() {
			scan(ctx, cfg, tx, rx)
			wgThreads.Done()
		}()
	}

	wgRx.Add(1)
	go func() {
		for res := range rx {
			runs = append(runs, res.Results)
		}
		wgRx.Done()
	}()

	contains := func(slice []string, item string) bool {
		for _, elem := range slice {
			if elem == item {
				return true
			}
		}
		return false
	}

	for i, tag := range payload.References.Spec.Tags {
		// scan only user specified components if provided
		// on command line
		if len(cfg.Components) > 0 && !contains(cfg.Components, tag.Name) {
			continue
		}
		tag := tag
		tx <- &Request{Tag: &tag}
		if limit > 0 && i == limit-1 {
			break
		}
	}

	close(tx)
	wgThreads.Wait()
	close(rx)
	wgRx.Wait()

	return runs, nil
}

func scan(ctx context.Context, cfg *types.Config, tx <-chan *Request, rx chan<- *Result) {
	for req := range tx {
		ValidateTag(ctx, cfg, req.Tag, rx)
	}
}

func ValidateTag(ctx context.Context, cfg *types.Config, tag *v1.TagReference, rx chan<- *Result) {
	result := validateTag(ctx, tag, cfg)
	rx <- &Result{Results: result}
}

func RunLocalScan(ctx context.Context, cfg *types.Config, localBundlePath string) []*types.ScanResults {
	validations.SetRustDeniedCrypto(cfg.RustDeniedCrypto)
	validations.SetRustCertifiedModules(cfg.GetFIPSCertifiedModules())
	var runs []*types.ScanResults

	// Simulate payload based on local directory structure
	localPayload := simulateLocalPayload(localBundlePath, cfg.LocalTag)

	// Rest of the function follows the structure of RunPayloadScan
	parallelism := cfg.Parallelism
	limit := cfg.Limit

	tx := make(chan *Request, parallelism)
	rx := make(chan *Result, parallelism)
	var wgThreads sync.WaitGroup
	var wgRx sync.WaitGroup

	wgThreads.Add(parallelism)
	for i := 0; i < parallelism; i++ {
		go func() {
			scanLocal(ctx, cfg, tx, rx, localBundlePath)
			wgThreads.Done()
		}()
	}

	wgRx.Add(1)
	go func() {
		for res := range rx {
			runs = append(runs, res.Results)
		}
		wgRx.Done()
	}()

	for i, tag := range localPayload {
		// Optionally, filter tags based on some criteria
		tx <- &Request{Tag: tag}
		if limit > 0 && i == limit-1 {
			break
		}
	}

	close(tx)
	wgThreads.Wait()
	close(rx)
	wgRx.Wait()

	return runs
}

func scanLocal(ctx context.Context, cfg *types.Config, tx <-chan *Request, rx chan<- *Result, localBundlePath string) {
	for req := range tx {
		result := validateTagLocal(ctx, req.Tag, cfg, localBundlePath)
		rx <- &Result{Tag: req.Tag, Results: result}
	}
}

// simulateLocalPayload generates a slice of v1.TagReference for the local
// bundle. The optional tagName carries the release image tag identity so
// tag-scoped config exceptions can match; it does not affect path resolution.
func simulateLocalPayload(localBundlePath, tagName string) []*v1.TagReference {
	if localBundlePath == "" {
		return nil
	}

	mockTag := &v1.TagReference{
		Name: tagName,
		From: &corev1.ObjectReference{
			Name: "",
		},
	}

	tags := []*v1.TagReference{mockTag}
	return tags
}

func IsFailed(results []*types.ScanResults) bool {
	for _, result := range results {
		for _, res := range result.Items {
			if res.IsLevel(types.Error) {
				return true
			}
		}
	}
	return false
}

func IsWarnings(results []*types.ScanResults) bool {
	for _, result := range results {
		for _, res := range result.Items {
			if res.IsLevel(types.Warning) {
				return true
			}
		}
	}
	return false
}

func GetPayload(config *types.Config) (*release.ReleaseInfo, error) {
	var payload *release.ReleaseInfo
	var err error
	if config.FromURL != "" {
		payload, err = DownloadReleaseInfo(config.FromURL, config.PullSecret)
	} else {
		payload, err = ReadReleaseInfo(config.FromFile)
	}
	return payload, err
}

func DownloadReleaseInfo(url string, pullSecret string) (*release.ReleaseInfo, error) {
	// oc adm release info  --output json --pullspecs
	klog.InfoS("oc adm release info", "url", url)
	var cmd *exec.Cmd
	var stdout bytes.Buffer
	if pullSecret != "" {
		cmd = exec.CommandContext(context.Background(), "oc", "adm", "release", "-a", pullSecret, "info", "--output", "json", "--pullspecs", url)
	} else {
		cmd = exec.CommandContext(context.Background(), "oc", "adm", "release", "info", "--output", "json", "--pullspecs", url)
	}

	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	releaseInfo := &release.ReleaseInfo{}
	if err := json.Unmarshal(stdout.Bytes(), releaseInfo); err != nil {
		return nil, err
	}
	return releaseInfo, nil
}

func ReadReleaseInfo(filename string) (*release.ReleaseInfo, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	releaseInfo := &release.ReleaseInfo{}
	if err := json.Unmarshal(data, releaseInfo); err != nil {
		return nil, err
	}
	return releaseInfo, nil
}

func validateTag(ctx context.Context, tag *v1.TagReference, cfg *types.Config) *types.ScanResults {
	image := tag.From.Name

	// skip over ignored images
	for _, ignoredImage := range cfg.FilterImages {
		if ignoredImage == image {
			klog.InfoS("Ignoring image", "image", image)
			return types.NewScanResults().Append(types.NewScanResult().SetTag(tag).Success())
		}
	}

	// pull
	if err := podman.Pull(ctx, image, cfg.InsecurePull); err != nil {
		return types.NewScanResults().Append(types.NewScanResult().SetTag(tag).SetError(err))
	}
	// mount
	mountPath, err := podman.Mount(ctx, image)
	if err != nil {
		return types.NewScanResults().Append(types.NewScanResult().SetTag(tag).SetError(err))
	}
	defer func() {
		_ = podman.Unmount(ctx, image)
	}()
	// get openshift component
	component, _ := podman.GetOpenshiftComponentFromImage(ctx, image)
	if component != nil {
		klog.V(1).InfoS("found operator", "component", component.Component, "source_location", component.SourceLocation, "maintainer_component", component.MaintainerComponent, "is_bundle", component.IsBundle)
	}
	// skip if bundle image
	if component.IsBundle {
		return types.NewScanResults().Append(types.NewScanResult().SetTag(tag).Skipped())
	}

	if cfg.UseRPMScan {
		// Same as "scan node", essentially meaning to
		//  - only scan files from rpms;
		//  - skip per-tag and per-component config rules.
		return rpmRootScan(ctx, cfg, mountPath)
	}

	if cfg.Java {
		disabledAlgorithms := []string{
			"DH keySize < 2048", "TLSv1.1", "TLSv1", "SSLv3", "SSLv2",
			"TLS_RSA_WITH_AES_256_CBC_SHA256", "TLS_RSA_WITH_AES_256_CBC_SHA", "TLS_RSA_WITH_AES_128_CBC_SHA256",
			"TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_AES_256_GCM_SHA384", "TLS_RSA_WITH_AES_128_GCM_SHA256", "DHE_DSS",
			"RSA_EXPORT", "DHE_DSS_EXPORT", "DHE_RSA_EXPORT", "DH_DSS_EXPORT", "DH_RSA_EXPORT", "DH_anon", "ECDH_anon",
			"DH_RSA", "DH_DSS", "ECDH", "3DES_EDE_CBC", "DES_CBC", "RC4_40", "RC4_128", "DES40_CBC", "RC2", "HmacMD5",
		}
		if len(cfg.JavaDisabledAlgorithms) > 0 {
			disabledAlgorithms = cfg.JavaDisabledAlgorithms
		}
		if err := podman.ScanJava(ctx, image, disabledAlgorithms); err != nil {
			return types.NewScanResults().Append(types.NewScanResult().SetTag(tag).SetError(err))
		}
	}

	return walkDirScan(ctx, cfg, tag, component, mountPath)
}

// validateTagLocal adapts validateTag for a local directory path.
func validateTagLocal(ctx context.Context, tag *v1.TagReference, cfg *types.Config, bundlePath string) *types.ScanResults {
	// The tag only carries identity (for tag-scoped config exceptions);
	// the bundle path is the scan root regardless of tag name. Clean keeps
	// the pre-tag behavior of filepath.Join (e.g. strips trailing slashes
	// so stripMountPath yields absolute inner paths).
	localTagPath := filepath.Clean(bundlePath)

	// Verify the path exists and is a directory.
	fileInfo, err := os.Stat(localTagPath)
	if err != nil {
		if os.IsNotExist(err) {
			klog.Errorf("Local tag path does not exist: %s", localTagPath)
			return types.NewScanResults().Append(types.NewScanResult().SetTag(tag).SetError(err))
		}
		klog.Errorf("Error accessing local tag path: %s, error: %v", localTagPath, err)
		return types.NewScanResults().Append(types.NewScanResult().SetTag(tag).SetError(err))
	}
	if !fileInfo.IsDir() {
		err := fmt.Errorf("expected a directory at the local tag path: %s", localTagPath)
		klog.Error(err)
		return types.NewScanResults().Append(types.NewScanResult().SetTag(tag).SetError(err))
	}

	// Since the local bundle does not require a pull or mount, we skip
	// directly to scanning. In this case, OpenshiftComponent information
	// is either not supplied, or a list of one that maps to the unpacked
	// image from the local bundle structure. At this point, validation
	// logic will have prevented users from passing in more than one
	// component.
	component := &types.OpenshiftComponent{}
	switch len(cfg.Components) {
	case 0:
		// Scan without any component filtering to maintain backwards
		// compatibility.
	case 1:
		component.Component = cfg.Components[0]
	}

	return walkDirScan(ctx, cfg, tag, component, localTagPath)
}

// imagePhase is a single stage of the image validation pipeline.
type imagePhase func(ctx context.Context, cfg *types.Config, tag *v1.TagReference, component *types.OpenshiftComponent, mountPath string, results *types.ScanResults)

func walkDirScan(ctx context.Context, cfg *types.Config, tag *v1.TagReference, component *types.OpenshiftComponent, mountPath string) *types.ScanResults {
	results := types.NewScanResults()
	for _, phase := range []imagePhase{
		validateOSPhase,
		validateCryptoProfilePhase,
		scanBinariesPhase,
		validateModuleArtifactsPhase,
	} {
		phase(ctx, cfg, tag, component, mountPath, results)
	}
	logPipelineSummary(tag, component, results)
	return results
}

func validateOSPhase(_ context.Context, cfg *types.Config, tag *v1.TagReference, component *types.OpenshiftComponent, mountPath string, results *types.ScanResults) {
	certifiedDistributions := cfg.GetCertifiedDistributions()
	if len(certifiedDistributions) == 0 || cfg.ShouldIgnoreOSValidation(tag, component, types.ErrOSNotCertified) {
		return
	}
	osInfo := validations.ValidateOS(cfg, mountPath)
	results.Append(types.NewScanResult().SetOS(osInfo).SetComponent(component).SetTag(tag))
}

func validateCryptoProfilePhase(_ context.Context, cfg *types.Config, tag *v1.TagReference, component *types.OpenshiftComponent, mountPath string, results *types.ScanResults) {
	if !cfg.UseCryptoProfileValidation() {
		return
	}
	res := types.NewScanResult().SetComponent(component).SetTag(tag).SetPath(validations.CryptoPolicyConfigPath)
	ve, checked := validations.ValidateCryptoProfile(cfg, mountPath)
	if !checked {
		// No requirement applied to this image; don't report a row.
		return
	}
	if ve == nil {
		results.Append(res.Success())
		return
	}
	if cfg.ShouldIgnoreOSValidation(tag, component, ve.Error) {
		return
	}
	results.Append(res.SetValidationError(ve))
}

func scanBinariesPhase(ctx context.Context, cfg *types.Config, tag *v1.TagReference, component *types.OpenshiftComponent, mountPath string, results *types.ScanResults) {
	for _, m := range cfg.GetFIPSCertifiedModules() {
		if m.Module == "go" && m.IsBinarySource() && m.CertifiedArtifactMinVersion != "" {
			validations.SetGoFIPSMinVersion(m.CertifiedArtifactMinVersion)
			break
		}
	}

	errIgnoreLists := []types.ErrIgnoreList{cfg.ErrIgnores}
	if tag != nil {
		if i, ok := cfg.TagIgnores[tag.Name]; ok {
			errIgnoreLists = append(errIgnoreLists, i.ErrIgnores)
		}
	}
	if component != nil {
		if i, ok := cfg.PayloadIgnores[component.Component]; ok {
			errIgnoreLists = append(errIgnoreLists, i.ErrIgnores)
		}
	}

	var scanned, skipped int
	if err := filepath.WalkDir(mountPath, func(path string, file fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		innerPath := stripMountPath(mountPath, path)
		if file.IsDir() {
			if cfg.IgnoreDirWithComponent(innerPath, component) {
				return filepath.SkipDir
			}
			return nil
		}
		if !file.Type().IsRegular() {
			return nil
		}
		fi, err := file.Info()
		if err != nil {
			return err
		}
		if fi.Mode().Perm()&0o111 == 0 {
			return nil
		}
		if cfg.IgnoreFileWithTag(innerPath, tag) || cfg.IgnoreFileWithComponent(innerPath, component) {
			return nil
		}
		klog.V(1).InfoS("scanning path", "path", path)
		res := validations.ScanBinary(ctx, mountPath, innerPath, cfg.RPMIgnores, errIgnoreLists...)
		if res.Skip {
			skipped++
			return nil
		}
		if !res.IsSuccess() && res.RPM != "" && cfg.IgnoreFileByRpm(innerPath, res.RPM) {
			return nil
		}
		res.SetTag(tag).SetComponent(component)
		scanned++
		if res.IsSuccess() {
			klog.V(1).InfoS("scanning success", "image", getImage(res), "path", innerPath, "status", "success")
		} else {
			status := res.Status()
			klog.InfoS("scanning "+status,
				"image", getImage(res),
				"path", innerPath,
				"error", res.Error.Error,
				"component", getComponent(res),
				"tag", getTag(res),
				"rpm", res.RPM,
				"status", status)
		}
		results.Append(res)
		return nil
	}); err != nil {
		results.Append(types.NewScanResult().SetError(err))
	}
	klog.V(1).InfoS("binary scan complete", "scanned", scanned, "skipped", skipped, "mountPath", mountPath)
}

func validateModuleArtifactsPhase(ctx context.Context, cfg *types.Config, tag *v1.TagReference, component *types.OpenshiftComponent, mountPath string, results *types.ScanResults) {
	if !cfg.UseFIPSModuleValidation() {
		return
	}
	modulesInUseSet := make(map[string]bool)
	for _, item := range results.Items {
		for _, m := range item.ModulesUsed {
			modulesInUseSet[m] = true
		}
	}
	if len(modulesInUseSet) == 0 {
		klog.V(1).InfoS("fips module validation skipped, no crypto modules detected", "mountPath", mountPath)
		return
	}
	var modulesInUse []string
	for m := range modulesInUseSet {
		modulesInUse = append(modulesInUse, m)
	}
	klog.V(1).InfoS("fips module validation", "modulesDetected", modulesInUse, "mountPath", mountPath)

	for _, module := range modulesInUse {
		if ve := validations.ValidateModule(ctx, cfg, mountPath, module); ve != nil {
			if cfg.Java {
				ve.SetWarning()
			}
			klog.InfoS("fips module validation failed", "module", module, "error", ve.Error, "mountPath", mountPath)
			results.Append(types.NewScanResult().SetValidationError(ve).SetComponent(component).SetTag(tag))
		} else {
			klog.V(1).InfoS("fips module validation passed", "module", module, "mountPath", mountPath)
		}
	}
}

func logPipelineSummary(tag *v1.TagReference, component *types.OpenshiftComponent, results *types.ScanResults) {
	var succeeded, failed, warnings int
	modules := make(map[string]bool)
	for _, r := range results.Items {
		switch {
		case r.IsSuccess():
			succeeded++
		case r.IsLevel(types.Warning):
			warnings++
		default:
			failed++
		}
		for _, m := range r.ModulesUsed {
			modules[m] = true
		}
	}
	var moduleList []string
	for m := range modules {
		moduleList = append(moduleList, m)
	}
	klog.V(1).InfoS(
		"pipeline complete",
		"image", getTag(&types.ScanResult{Tag: tag}),
		"component", getComponent(&types.ScanResult{Component: component}),
		"total", len(results.Items),
		"succeeded", succeeded,
		"failed", failed,
		"warnings", warnings,
		"cryptoModules", moduleList,
	)
}

func stripMountPath(mountPath, path string) string {
	return strings.TrimPrefix(path, mountPath)
}

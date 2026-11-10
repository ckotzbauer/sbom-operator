package syft

import (
	"context"
	"crypto"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"github.com/anchore/stereoscope/pkg/image"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/cataloging/filecataloging"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/format"
	"github.com/anchore/syft/syft/format/cyclonedxjson"
	"github.com/anchore/syft/syft/format/cyclonedxxml"
	"github.com/anchore/syft/syft/format/github"
	"github.com/anchore/syft/syft/format/spdxjson"
	"github.com/anchore/syft/syft/format/spdxtagvalue"
	"github.com/anchore/syft/syft/format/syftjson"
	"github.com/anchore/syft/syft/format/table"
	"github.com/anchore/syft/syft/format/text"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
	"github.com/ckotzbauer/libk8soci/pkg/oci"
	"github.com/ckotzbauer/sbom-operator/internal"
	"github.com/ckotzbauer/sbom-operator/internal/kubernetes"
	internaloci "github.com/ckotzbauer/sbom-operator/internal/oci"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/sirupsen/logrus"
)

type Syft struct {
	sbomFormat       string
	resolveVersion   func() string
	proxyRegistryMap map[string]string
	appVersion       string
	resolvedFormat   *FormatVersion
	stripCpes        bool
}

func New(sbomFormat string, proxyRegistryMap map[string]string, appVersion string, resolvedFormat *FormatVersion, stripCpes bool) *Syft {
	return &Syft{
		sbomFormat:       sbomFormat,
		resolveVersion:   getSyftVersion,
		proxyRegistryMap: proxyRegistryMap,
		appVersion:       appVersion,
		resolvedFormat:   resolvedFormat,
		stripCpes:        stripCpes,
	}
}

func (s Syft) WithSyftVersion(version string) Syft {
	s.resolveVersion = func() string { return version }
	return s
}

// MediaType returns the media type of the SBOMs ExecuteSyft produces.
func (s *Syft) MediaType() types.MediaType {
	var resolved FormatVersion
	if s.resolvedFormat != nil {
		resolved = *s.resolvedFormat
	}
	return MediaTypeForFormat(s.sbomFormat, resolved)
}

func (s *Syft) ExecuteSyft(img *oci.RegistryImage, catalogers []string) (string, error) {
	logrus.Infof("Processing image %s", img.ImageID)

	oriImage := img.Image
	oriImageID := img.ImageID

	err := kubernetes.ApplyProxyRegistry(img, true, s.proxyRegistryMap)
	if err != nil {
		return "", err
	}
	opts := image.RegistryOptions{InsecureUseHTTP: internal.OperatorConfig.InsecureHttpRegistry, Credentials: internaloci.ResolveCredentials(img, s.proxyRegistryMap)}
	src, err := getSource(context.Background(), &opts, img.ImageID)
	// revert image info to the original value - we want to register with original names
	img.Image = oriImage
	img.ImageID = oriImageID

	if err != nil {
		logrus.WithError(fmt.Errorf("failed to construct source from input registry:%s: %w", img.ImageID, err)).Error("Source-Creation failed")
		return "", err
	}

	defer func() {
		if src != nil {
			if err := src.Close(); err != nil {
				logrus.WithError(err).Infof("unable to close source")
			}
		}
		// Wipe only after src.Close(): stereoscope's own temp-dir cleanup must
		// run first, otherwise it operates on already-deleted paths (#908).
		if err := removeTempContents(); err != nil {
			logrus.WithError(err).Warn("Could not cleanup tmp directory")
		}
	}()

	cfg := syft.DefaultCreateSBOMConfig().
		WithParallelism(5).
		WithTool("sbom-operator", s.appVersion).
		WithFilesConfig(
			filecataloging.DefaultConfig().
				WithSelection(file.FilesOwnedByPackageSelection).
				WithHashers(
					crypto.SHA1,
					crypto.SHA256,
				),
		)

	if s.stripCpes {
		cfg = cfg.WithDataGenerationConfig(cataloging.DefaultDataGenerationConfig().WithGenerateCPEs(false))
	}
	if len(catalogers) > 0 {
		cfg = cfg.WithCatalogerSelection(BuildCatalogerSelection(catalogers))
	}
	result, err := syft.CreateSBOM(context.Background(), src, cfg)
	if err != nil {
		logrus.WithError(err).Error("SBOM-Creation failed")
		return "", err
	}

	if s.stripCpes {
		stripCPEs(result)
	}

	// you can use other formats such as format.CycloneDxJSONOption or format.SPDXJSONOption ...
	var resolved FormatVersion
	if s.resolvedFormat != nil {
		resolved = *s.resolvedFormat
	}
	encoder, err := GetEncoderWithVersion(resolved, s.sbomFormat)
	if err != nil {
		logrus.WithError(err).Error("Could not resolve encoder")
		return "", err
	}

	b, err := format.Encode(*result, encoder)
	if err != nil {
		logrus.WithError(err).Error("Encoding of result failed")
		return "", err
	}

	bom := string(b)
	return bom, nil
}

// stripCPEs removes all CPE attributes from the SBOM's packages. CPEs are
// excluded from the package ID hash, so IDs and relationships stay unchanged.
// The package collection exposes no in-place mutation API (every accessor
// returns copies), so the collection is rebuilt with CPEs cleared.
func stripCPEs(document *sbom.SBOM) {
	if document == nil || document.Artifacts.Packages == nil {
		return
	}

	stripped := pkg.NewCollection()
	for p := range document.Artifacts.Packages.Enumerate() {
		p.CPEs = nil
		stripped.Add(p)
	}
	document.Artifacts.Packages = stripped
}

func getSource(ctx context.Context, registryOptions *image.RegistryOptions, userInput string) (source.Source, error) {
	cfg := syft.DefaultGetSourceConfig().
		WithSources("registry").
		WithRegistryOptions(registryOptions)

	var err error
	src, err := syft.GetSource(ctx, userInput, cfg)
	if err != nil {
		return nil, fmt.Errorf("could not determine source: %w", err)
	}

	return src, nil
}

func GetEncoder(sbomFormat string) (sbom.FormatEncoder, error) {
	switch sbomFormat {
	case "json", "syftjson":
		return syftjson.NewFormatEncoder(), nil
	case "cyclonedx", "cyclone", "cyclonedxxml":
		return cyclonedxxml.NewFormatEncoderWithConfig(cyclonedxxml.DefaultEncoderConfig())
	case "cyclonedxjson":
		return cyclonedxjson.NewFormatEncoderWithConfig(cyclonedxjson.DefaultEncoderConfig())
	case "spdx", "spdxtv", "spdxtagvalue":
		return spdxtagvalue.NewFormatEncoderWithConfig(spdxtagvalue.DefaultEncoderConfig())
	case "spdxjson":
		return spdxjson.NewFormatEncoderWithConfig(spdxjson.DefaultEncoderConfig())
	case "github", "githubjson":
		return github.NewFormatEncoder(), nil
	case "text":
		return text.NewFormatEncoder(), nil
	case "table":
		return table.NewFormatEncoder(), nil
	default:
		return syftjson.NewFormatEncoder(), nil
	}
}

func GetFileName(sbomFormat string) string {
	switch sbomFormat {
	case "json", "syftjson", "cyclonedxjson", "spdxjson", "github", "githubjson":
		return "sbom.json"
	case "cyclonedx", "cyclone", "cyclonedxxml":
		return "sbom.xml"
	case "spdx", "spdxtv", "spdxtagvalue":
		return "sbom.spdx"
	case "text":
		return "sbom.txt"
	case "table":
		return "sbom.txt"
	default:
		return "sbom.json"
	}
}

func getSyftVersion() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		logrus.Warnf("failed to read build info")
	}

	for _, dep := range bi.Deps {
		if strings.EqualFold("github.com/anchore/syft", dep.Path) {
			return dep.Version
		}
	}

	return ""
}

func removeTempContents() error {
	dir := "/tmp"
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer closeOrLog(d)
	names, err := d.Readdirnames(-1)
	if err != nil {
		return err
	}
	for _, name := range names {
		err = os.RemoveAll(filepath.Join(dir, name))
		if err != nil {
			return err
		}
	}
	return nil
}

func closeOrLog(c io.Closer) {
	if err := c.Close(); err != nil {
		logrus.WithError(err).Warnf("Could not close file")
	}
}

// BuildCatalogerSelection translates the configured cataloger expressions into Syft's SelectionRequest.
// Syft's WithExpression natively handles:
// - "+expr": adds catalogers to the default set
// - "-expr": removes catalogers from the default set
// - "expr" (without prefix): restricts selection to the specified catalogers or tags
func BuildCatalogerSelection(expressions []string) cataloging.SelectionRequest {
	req := cataloging.NewSelectionRequest()

	for _, raw := range expressions {
		for _, token := range strings.Split(raw, ",") {
			expr := strings.TrimSpace(token)
			if expr != "" {
				req = req.WithExpression(expr)
			}
		}
	}

	return req
}

// ConvertSbom decodes an existing SBOM string (e.g. SPDX JSON, SPDX tag-value, or Syft JSON)
// and re-encodes it into the requested target media type (e.g. CycloneDX JSON).
func (s *Syft) ConvertSbom(rawSbom string, targetMediaType types.MediaType) (string, error) {
	if strings.TrimSpace(rawSbom) == "" {
		return "", nil
	}

	targetFormat, err := internaloci.GetFormat(targetMediaType)
	if err != nil {
		return "", err
	}

	parsedSbom, _, _, err := format.Decode(strings.NewReader(rawSbom))
	if err != nil {
		return "", fmt.Errorf("failed to decode SBOM for conversion: %w", err)
	}

	if s.stripCpes {
		stripCPEs(parsedSbom)
	}

	// Honour --format-version when the conversion target is the configured family;
	// otherwise Syft's default version of the target family applies.
	var encoder sbom.FormatEncoder
	if s.resolvedFormat != nil && s.resolvedFormat.Family != "" && s.resolvedFormat.Family == EffectiveFamily(targetFormat, FormatVersion{}) {
		encoder, err = GetEncoderWithVersion(*s.resolvedFormat, targetFormat)
	} else {
		encoder, err = GetEncoder(targetFormat)
	}
	if err != nil {
		return "", fmt.Errorf("failed to resolve encoder for %s: %w", targetFormat, err)
	}

	encodedBytes, err := format.Encode(*parsedSbom, encoder)
	if err != nil {
		return "", fmt.Errorf("failed to encode SBOM to %s: %w", targetFormat, err)
	}

	return string(encodedBytes), nil
}

package oci

import (
	"context"
	"fmt"

	"github.com/ckotzbauer/sbom-operator/internal"
	"github.com/ckotzbauer/sbom-operator/internal/oci"
	"github.com/ckotzbauer/sbom-operator/internal/target"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/sirupsen/logrus"
)

type OciTarget struct {
	registry   string
	userName   string
	token      string
	sbomFormat string
}

func NewOciTarget(registry, userName, token, format string) *OciTarget {
	return &OciTarget{
		registry:   registry,
		userName:   userName,
		token:      token,
		sbomFormat: format,
	}
}

func (g *OciTarget) ValidateConfig() error {
	if g.registry == "" {
		return fmt.Errorf("%s is empty", internal.ConfigKeyGitRepository)
	}

	if g.userName == "" {
		return fmt.Errorf("%s is empty", internal.ConfigKeyOciUser)
	}

	if g.token == "" {
		return fmt.Errorf("%s is empty", internal.ConfigKeyOciToken)
	}

	if g.sbomFormat == "" {
		return fmt.Errorf("%s is empty", internal.ConfigKeyFormat)
	}

	return nil
}

func (g *OciTarget) Initialize() error {
	return nil
}

func (g *OciTarget) ProcessSbom(ctx context.Context, tctx *target.TargetContext) error {
	ref, err := name.ParseReference(tctx.Image.ImageID)
	if err != nil {
		logrus.WithError(err).Errorf("failed to parse reference %s", tctx.Image.ImageID)
		return err
	}

	b := []byte(tctx.Attestation.Sbom)
	opts := []remote.Option{
		remote.WithAuth(authn.FromConfig(authn.AuthConfig{
			Username:      g.userName,
			Password:      g.token,
			Auth:          "",
			IdentityToken: "",
			RegistryToken: "",
		})),
	}

	dstRef, err := oci.CreateTag(ref, g.registry)
	if err != nil {
		logrus.WithError(err).Error("failed to create tag")
		return err
	}

	sbomType := oci.GetMediaType(g.sbomFormat)
	logrus.Debugf("Uploading SBOM file for [%s] to [%s] with mediaType [%s]", ref.Name(), dstRef.Name(), sbomType)
	img, err := oci.CreateImage(b, sbomType)
	if err != nil {
		logrus.WithError(err).Error("failed to create image")
		return err
	}

	err = remote.Write(dstRef, img, opts...)
	if err != nil {
		logrus.WithError(err).Error("failed to write image to oci-registrys")
	}

	return err
}

func (g *OciTarget) LoadImages(ctx context.Context) ([]*target.TargetImage, error) {
	return []*target.TargetImage{}, nil
}

// SupportsDriftDetection is false: LoadImages never lists the attached SBOMs, so every
// image would look missing on each reconcile run.
func (g *OciTarget) SupportsDriftDetection() bool {
	return false
}

func (g *OciTarget) Remove(ctx context.Context, allImages []*target.TargetImage) error {
	return nil
}

func (g *OciTarget) IsNamespaceAware() bool {
	return false
}

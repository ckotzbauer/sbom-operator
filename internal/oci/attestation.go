package oci

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	liboci "github.com/ckotzbauer/libk8soci/pkg/oci"
	"github.com/ckotzbauer/sbom-operator/internal"
	"github.com/ckotzbauer/sbom-operator/internal/kubernetes"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	ggcrremote "github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
	sigstoreoci "github.com/sigstore/cosign/v3/pkg/oci"
	ociremote "github.com/sigstore/cosign/v3/pkg/oci/remote"
	"github.com/sirupsen/logrus"
)

const (
	ScopeAnnotationKey              string          = "dev.sigstore.sbom.scope"
	ScopeAll                        string          = "all"
	ScopeContainer                  string          = "container"
	MediaTypeDsseEnvelope           types.MediaType = "application/vnd.dsse.envelope.v1+json"
	MediaTypeInToto                 types.MediaType = "application/vnd.in-toto+json"
	DockerReferenceTypeAnnotation                   = "vnd.docker.reference.type"
	DockerReferenceDigestAnnotation                 = "vnd.docker.reference.digest"
	DockerAttestationManifestType                   = "attestation-manifest"
	InTotoPredicateTypeAnnotation                   = "in-toto.io/predicate-type"
)

// imageSbomScopes lists scopes that can replace a Syft image scan without changing their identity.
var imageSbomScopes = [...]string{ScopeAll, ScopeContainer}

// IsImageSbomScope reports whether a scope can replace a Syft image scan.
func IsImageSbomScope(scope string) bool {
	return slices.Contains(imageSbomScopes[:], scope)
}

// dsseEnvelope represents the outer Dead Simple Signing Envelope stored by cosign attest.
type dsseEnvelope struct {
	PayloadType string `json:"payloadType"`
	Payload     string `json:"payload"`
}

// inTotoStatement represents the decoded in-toto v0.1 / v1 statement inside the DSSE payload.
type inTotoStatement struct {
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

// AttestationSbom holds an extracted SBOM string and its OCI layer annotations.
type AttestationSbom struct {
	Scope     string
	Sbom      string
	MediaType types.MediaType
}

type sigstoreBundle struct {
	MediaType    string          `json:"mediaType"`
	DsseEnvelope json.RawMessage `json:"dsseEnvelope"`
}

// FetchSbomAttestations pulls OCI attestations for a given image reference
// and extracts all supported SBOMs (via direct MediaType or DSSE In-Toto predicateType).
func FetchSbomAttestations(ctx context.Context, img *liboci.RegistryImage, proxyRegistryMap map[string]string) ([]*AttestationSbom, error) {
	oriImage := img.Image
	oriImageID := img.ImageID

	if err := kubernetes.ApplyProxyRegistry(img, true, proxyRegistryMap); err != nil {
		return nil, err
	}
	defer func() {
		img.Image = oriImage
		img.ImageID = oriImageID
	}()

	credentials := ResolveCredentials(img, proxyRegistryMap)

	var nameOpts []name.Option
	if internal.OperatorConfig.InsecureHttpRegistry {
		nameOpts = append(nameOpts, name.Insecure)
	}

	ref, err := name.ParseReference(img.ImageID, nameOpts...)
	if err != nil {
		return nil, fmt.Errorf("parsing image reference %s: %w", img.ImageID, err)
	}

	regOpts := []ggcrremote.Option{
		ggcrremote.WithContext(ctx),
		RemoteAuthOption(credentials),
	}
	ociOpts := ociremote.WithRemoteOptions(regOpts...)

	var result []*AttestationSbom

	if se, err := ociremote.SignedEntity(ref, ociOpts); err == nil {
		// 1. Check if the signed entity is a Multi-Arch Image Index (e.g. Docker BuildKit SBOM/Attestation index)
		if sii, ok := se.(sigstoreoci.SignedImageIndex); ok {
			if idxManifest, err := sii.IndexManifest(); err != nil {
				logrus.WithError(err).Debugf("Failed to get index manifest for image: '%s'", img.ImageID)
			} else if idxManifest != nil {
				subjectDigests := make(map[string]bool, len(idxManifest.Manifests))
				for _, m := range idxManifest.Manifests {
					if m.Annotations[DockerReferenceTypeAnnotation] != DockerAttestationManifestType &&
						(m.Platform == nil || m.Platform.Architecture != "unknown" || m.Platform.OS != "unknown") {
						subjectDigests[m.Digest.String()] = true
					}
				}

				seenScopes := make(map[string]bool)
				for _, m := range idxManifest.Manifests {
					if m.Annotations[DockerReferenceTypeAnnotation] == DockerAttestationManifestType ||
						(m.Platform != nil && m.Platform.Architecture == "unknown" && m.Platform.OS == "unknown") {
						if refDigest := m.Annotations[DockerReferenceDigestAnnotation]; refDigest != "" && !subjectDigests[refDigest] {
							logrus.Debugf("Skipping attestation manifest %s referencing unknown subject digest %s", m.Digest, refDigest)
							continue
						}
						attImg, err := sii.SignedImage(m.Digest)
						if err != nil {
							logrus.WithError(err).Debugf("Failed to load attestation manifest image %s from index", m.Digest)
							continue
						}
						logrus.Tracef("Found index manifest. Extracting SBOMs from attestation manifest layer: %s", m.Digest)
						for _, sbom := range extractSbomsFromImageLayers(attImg, m.Annotations) {
							if !seenScopes[sbom.Scope] {
								seenScopes[sbom.Scope] = true
								result = append(result, sbom)
							}
						}
					}
				}
			}
		}
		// 2. Cosign SBOM Attachment (sha256-<digest>.sbom via "cosign attach sbom")
		if f, err := se.Attachment("sbom"); err == nil && f != nil {
			if mt, err := f.MediaType(); err == nil {
				if rawPayload, err := f.Payload(); err == nil && len(rawPayload) > 0 {
					logrus.Tracef("Found attachment with MediaType: %s.", mt)
					result = append(result, parseAttestationPayload(mt, rawPayload, nil)...)
				}
			}
		}

		// 3. Cosign Attestations (sha256-<digest>.att via "cosign attest")
		if atts, err := se.Attestations(); err == nil {
			if sigs, err := atts.Get(); err == nil {
				for _, sig := range sigs {
					layerMediaType, err := sig.MediaType()
					if err != nil {
						continue
					}
					rawPayload, err := sig.Payload()
					if err != nil || len(rawPayload) == 0 {
						continue
					}
					anns, _ := sig.Annotations()
					logrus.Tracef("Found attestation with MediaType: %s.", layerMediaType)
					result = append(result, parseAttestationPayload(layerMediaType, rawPayload, anns)...)
				}
			}
		}
	} else {
		logrus.WithError(err).Debugf("No signed entity found for image: '%s'", img.ImageID)
	}

	// 4. OCI 1.1 Referrers (Cosign v3 Bundles & ORAS Attached SBOMs)
	if digestRef, err := ociremote.ResolveDigest(ref, ociOpts); err == nil {
		if indexManifest, err := ociremote.Referrers(digestRef, "", ociOpts); err == nil && indexManifest != nil {
			for _, desc := range indexManifest.Manifests {
				referrerRef := digestRef.Context().Digest(desc.Digest.String())
				referrerImg, err := ggcrremote.Image(referrerRef, regOpts...)
				if err != nil {
					logrus.WithError(err).Debugf("Can't get referrer (MediaType: '%s', Size: '%d') for base image: '%s'", desc.MediaType, desc.Size, img.Image)
					continue
				}
				logrus.Tracef("Found referrer (MediaType: '%s', Size: '%d') for base image: '%s'", desc.MediaType, desc.Size, img.Image)
				result = append(result, extractSbomsFromImageLayers(referrerImg, desc.Annotations)...)
			}
		} else {
			logrus.WithError(err).Debugf("No referrers found for image: '%s'", img.ImageID)
		}
	} else {
		logrus.WithError(err).Debugf("Could not resolve digest for image: '%s'", img.ImageID)
	}

	return result, err
}

func isSupportedSbomMediaType(mt types.MediaType) bool {
	switch mt {
	case CycloneDXJSONMediaType, CycloneDXXMLMediaType, SPDXJSONMediaType, SPDXMediaType, SyftMediaType:
		return true
	default:
		return false
	}
}

func extractFromDsseEnvelope(rawEnvelope []byte) (string, types.MediaType, error) {
	var env dsseEnvelope
	logrus.Debugf("Extracting DSSE envelope with size: %d", len(rawEnvelope))
	if err := json.Unmarshal(rawEnvelope, &env); err != nil {
		return "", "", err
	}
	if env.Payload == "" {
		return "", "", fmt.Errorf("empty payload in DSSE envelope")
	}

	decodedStatement, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return "", "", err
	}
	return extractFromInTotoStatement(decodedStatement)
}

func extractFromInTotoStatement(rawStatement []byte) (string, types.MediaType, error) {
	var stmt inTotoStatement
	logrus.Debugf("Extracting inToto statement with size: %d", len(rawStatement))
	if err := json.Unmarshal(rawStatement, &stmt); err != nil {
		return "", "", err
	}
	if len(stmt.Predicate) == 0 {
		return "", "", fmt.Errorf("empty predicate in in-toto statement")
	}

	mt := mapPredicateTypeToMediaType(stmt.PredicateType)
	if mt == "" {
		return "", "", fmt.Errorf("not supported PredicateType: %s", stmt.PredicateType)
	}
	return string(stmt.Predicate), mt, nil
}

func extractSbomsFromImageLayers(img v1.Image, manifestAnnotations map[string]string) []*AttestationSbom {
	var found []*AttestationSbom
	manifest, err := img.Manifest()
	if err != nil {
		logrus.WithError(err).Debugf("Failed to fetch manifest")
		return nil
	}

	layers, err := img.Layers()
	if err != nil {
		logrus.WithError(err).Debugf("Failed to fetch layers")
		return nil
	}
	for i, layer := range layers {
		mt, err := layer.MediaType()
		if err != nil {
			logrus.WithError(err).Debugf("Failed to fetch MediaType")
			continue
		}
		if i < len(manifest.Layers) {
			if predType := manifest.Layers[i].Annotations[InTotoPredicateTypeAnnotation]; predType != "" && mapPredicateTypeToMediaType(predType) == "" {
				logrus.Debugf("Skipping layer with unsupported in-toto predicate type: %s", predType)
				continue
			}
		}
		rc, err := layer.Uncompressed()
		if err != nil {
			logrus.WithError(err).Debugf("Failed to fetch Uncompressed data")
			continue
		}
		rawPayload, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil || len(rawPayload) == 0 {
			logrus.WithError(err).Debugf("Failed to read payload")
			continue
		}

		anns := make(map[string]string)
		for k, v := range manifestAnnotations {
			anns[k] = v
		}
		if i < len(manifest.Layers) {
			logrus.Debugf("Checking manifest layer '%s' on layer %d/%d", manifest.Layers[i].Digest, i+1, len(manifest.Layers))
			for k, v := range manifest.Layers[i].Annotations {
				anns[k] = v
			}
		}

		logrus.Tracef("Found layer with MediaType: %s.", mt)
		found = append(found, parseAttestationPayload(mt, rawPayload, anns)...)
	}

	return found
}

func parseAttestationPayload(layerMediaType types.MediaType, rawPayload []byte, anns map[string]string) []*AttestationSbom {
	var sbomContent string
	var detectedMediaType types.MediaType
	var err error

	switch {
	case isSupportedSbomMediaType(layerMediaType):
		// Unwrap in-toto statement if an in-toto envelope was attached with a direct SBOM mediaType
		if content, mt, inTotoErr := extractFromInTotoStatement(rawPayload); inTotoErr == nil && content != "" {
			sbomContent = content
			detectedMediaType = mt
		} else {
			sbomContent = string(rawPayload)
			detectedMediaType = layerMediaType
		}

	case layerMediaType == MediaTypeDsseEnvelope:
		sbomContent, detectedMediaType, err = extractFromDsseEnvelope(rawPayload)

	case layerMediaType == MediaTypeInToto:
		// Try DSSE envelope first, then fallback to unsigned in-toto statement (e.g. Docker BuildKit)
		sbomContent, detectedMediaType, err = extractFromDsseEnvelope(rawPayload)
		if err != nil || sbomContent == "" {
			sbomContent, detectedMediaType, err = extractFromInTotoStatement(rawPayload)
		}

	case strings.HasPrefix(string(layerMediaType), "application/vnd.dev.sigstore.bundle"):
		var bundle sigstoreBundle
		if err = json.Unmarshal(rawPayload, &bundle); err == nil && len(bundle.DsseEnvelope) > 0 {
			sbomContent, detectedMediaType, err = extractFromDsseEnvelope(bundle.DsseEnvelope)
		}
	default:
		logrus.Debugf("Unsupported layer MediaType: %s", layerMediaType)
	}

	if err != nil || sbomContent == "" {
		logrus.WithError(err).Debugf("Found no content for layer MediaType: %s", layerMediaType)
		return nil
	}

	// According to SBOM_SPEC.md: if "dev.sigstore.sbom.scope" is missing, the scope "all" applies.
	scopes := resolveScopes(anns)
	var items []*AttestationSbom
	for _, scope := range scopes {
		logrus.Debugf("Extracted SBOM (mediaType=%s, scope=%s)", detectedMediaType, scope)
		items = append(items, &AttestationSbom{
			Scope:     scope,
			MediaType: detectedMediaType,
			Sbom:      sbomContent,
		})
	}

	return items
}

func resolveScopes(annotations map[string]string) []string {
	if annotations == nil {
		return []string{ScopeAll}
	}
	raw := strings.TrimSpace(annotations[ScopeAnnotationKey])
	if raw == "" {
		return []string{ScopeAll}
	}
	// Multiple scopes can be comma separated ("scope1,scope2").
	parts := strings.Split(raw, ",")
	var scopes []string
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			scopes = append(scopes, trimmed)
		}
	}
	if len(scopes) == 0 {
		return []string{ScopeAll}
	}
	return scopes
}

func mapPredicateTypeToMediaType(predicateType string) types.MediaType {
	switch {
	case strings.HasPrefix(predicateType, "https://cyclonedx.org/"):
		return GetMediaType(CycloneDXJSONMediaType)
	case strings.HasPrefix(predicateType, "https://spdx.dev/"):
		return GetMediaType(SPDXJSONMediaType)
	case strings.HasPrefix(predicateType, "https://syft.anchore.com/"):
		return GetMediaType(SyftMediaType)
	default:
		return ""
	}
}

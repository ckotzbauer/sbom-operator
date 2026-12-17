package main

import (
	"fmt"
	"net/http"
	"runtime"
	"time"

	"github.com/ckotzbauer/libstandard"
	"github.com/ckotzbauer/sbom-operator/internal"
	"github.com/ckotzbauer/sbom-operator/internal/daemon"
	"github.com/ckotzbauer/sbom-operator/internal/kubernetes"
	"github.com/ckotzbauer/sbom-operator/internal/processor"
	"github.com/ckotzbauer/sbom-operator/internal/syft"
	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	_ "modernc.org/sqlite" // Required for RPM database cataloging in Syft
)

var (
	// Version sets the current Operator version
	Version = "0.0.1"
	Commit  = "main"
	Date    = ""
	BuiltBy = ""
)

func newRootCmd() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:   "sbom-operator",
		Short: "An operator for cataloguing all k8s-cluster-images to multiple targets.",
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			internal.OperatorConfig = &internal.Config{}
			if err := libstandard.DefaultInitializer(internal.OperatorConfig, cmd, "sbom-operator"); err != nil {
				return err
			}
			// Fail fast in both modes (informer and cron) instead of failing on every run.
			if len(kubernetes.NormalizeNamespaces(internal.OperatorConfig.Namespaces)) > 0 && internal.OperatorConfig.NamespaceLabelSelector != "" {
				logrus.Fatal("The options namespaces and namespace-label-selector cannot be combined.")
			}
			// Resolve format-version through the single unified entry point.
			// Both daemon and informer paths receive the same resolved value.
			fv := syft.ResolveFormatVersionWithFamily(
				internal.OperatorConfig.Format,
				internal.OperatorConfig.FormatVersion,
			)
			if fv.Err != nil {
				logrus.WithFields(logrus.Fields{
					"format":         internal.OperatorConfig.Format,
					"format_version": internal.OperatorConfig.FormatVersion,
				}).WithError(fv.Err).Fatal("Invalid format-version configuration")
			}
			// Store resolved value in config for daemon/informer use.
			// Log effective format version for version-aware formats.
			if fv.Family != "" {
				logrus.WithFields(logrus.Fields{
					"sbom_format":  internal.OperatorConfig.Format,
					"sbom_family":  fv.Family,
					"sbom_version": fv.Version,
				}).Info("Resolved SBOM format version")
			}
			return nil
		},
		Run: func(cmd *cobra.Command, args []string) {
			printVersion()

			// Use the unified resolver (same result as PersistentPreRunE).
			fv := syft.ResolveFormatVersionWithFamily(
				internal.OperatorConfig.Format,
				internal.OperatorConfig.FormatVersion,
			)

			if internal.OperatorConfig.Cron != "" {
				daemon.Start(internal.OperatorConfig.Cron, Version, &fv)
			} else {
				k8s := kubernetes.NewClient(internal.OperatorConfig.IgnoreAnnotations, internal.OperatorConfig.FallbackPullSecret)
				sy := syft.New(internal.OperatorConfig.Format, libstandard.ToMap(internal.OperatorConfig.RegistryProxies), Version, &fv, internal.OperatorConfig.StripCpes)
				p := processor.New(k8s, sy)
				p.ListenForPods()
			}

			logrus.Info("Webserver is running at port 8080")
			http.HandleFunc("/health", health)

			server := &http.Server{
				Addr:              ":8080",
				ReadHeaderTimeout: 3 * time.Second,
			}

			logrus.WithError(server.ListenAndServe()).Fatal("Starting webserver failed!")
		},
	}

	libstandard.AddConfigFlag(rootCmd)
	libstandard.AddVerbosityFlag(rootCmd)
	rootCmd.PersistentFlags().String(internal.ConfigKeyCron, "", "Backround-Service interval (CRON)")
	rootCmd.PersistentFlags().String(internal.ConfigKeyFormat, "json", "SBOM-Format.")
	rootCmd.PersistentFlags().StringSlice(internal.ConfigKeyTargets, []string{"git"}, "Targets for created SBOMs (git, dtrack, oci, configmap).")
	rootCmd.PersistentFlags().Bool(internal.ConfigKeyIgnoreAnnotations, false, "Force analyzing of all images, including those from annotated pods.")
	rootCmd.PersistentFlags().String(internal.ConfigKeyGitWorkingTree, "/work", "Directory to place the git-repo.")
	rootCmd.PersistentFlags().String(internal.ConfigKeyGitRepository, "", "Git-Repository-URL (HTTPS).")
	rootCmd.PersistentFlags().String(internal.ConfigKeyGitBranch, "main", "Git-Branch to checkout.")
	rootCmd.PersistentFlags().String(internal.ConfigKeyGitPath, "", "Folder-Path inside the Git-Repository.")
	rootCmd.PersistentFlags().String(internal.ConfigKeyGitAccessToken, "", "Git-Access-Token.")
	rootCmd.PersistentFlags().String(internal.ConfigKeyGitUserName, "", "Git-Username.")
	rootCmd.PersistentFlags().String(internal.ConfigKeyGitPassword, "", "Git-Password.")
	rootCmd.PersistentFlags().String(internal.ConfigKeyGitAuthorName, "", "Author name to use for Git-Commits.")
	rootCmd.PersistentFlags().String(internal.ConfigKeyGitAuthorEmail, "", "Author email to use for Git-Commits.")
	rootCmd.PersistentFlags().String(internal.ConfigKeyGitHubAppId, "", "GitHub App ID (for authentication).")
	rootCmd.PersistentFlags().String(internal.ConfigKeyGitHubAppInstallationId, "", "GitHub App Installation ID (for authentication).")
	rootCmd.PersistentFlags().String(internal.ConfigKeyPodLabelSelector, "", "Kubernetes Label-Selector for pods.")
	rootCmd.PersistentFlags().String(internal.ConfigKeyNamespaceLabelSelector, "", "Kubernetes Label-Selector for namespaces.")
	rootCmd.PersistentFlags().StringSlice(internal.ConfigKeyNamespaces, []string{}, "Kubernetes namespaces to scan. Only needs permissions on these namespaces (no cluster-wide access). Cannot be combined with namespace-label-selector.")
	rootCmd.PersistentFlags().Bool(internal.ConfigKeyDeleteOrphanImages, true, "Set to false to disable automatic removal of orphan images")
	rootCmd.PersistentFlags().String(internal.ConfigKeyDependencyTrackBaseUrl, "", "Dependency-Track base URL, e.g. 'https://dtrack.example.com'")
	rootCmd.PersistentFlags().String(internal.ConfigKeyDependencyTrackApiKey, "", "Dependency-Track API key")
	rootCmd.PersistentFlags().String(internal.ConfigKeyDependencyTrackWifTokenFile, "", "Dependency-Track: path of a projected service account token; enables workload identity federation instead of an API key")
	rootCmd.PersistentFlags().String(internal.ConfigKeyDependencyTrackWifProvider, "", "Dependency-Track: workload identity provider name")
	rootCmd.PersistentFlags().String(internal.ConfigKeyDependencyTrackWifServiceAccount, "", "Dependency-Track: service account to exchange the workload identity token for")
	rootCmd.PersistentFlags().String(internal.ConfigKeyDependencyTrackWifJwtHeader, "", "Dependency-Track: also send the workload identity token in this request header on every request, e.g. for a proxy in front of Dependency-Track (requires --dtrack-wif-token-file)")
	rootCmd.PersistentFlags().String(internal.ConfigKeyDependencyTrackLabelTagMatcher, "", "Dependency-Track Pod-Label-Tag matcher regex")
	rootCmd.PersistentFlags().String(internal.ConfigKeyDefaultParentProject, "", "Dependency-Track: Default parent project, as UUID, name or name:version")
	rootCmd.PersistentFlags().String(internal.ConfigKeyDependencyTrackDtrackKubernetesClusterIdMode, "tag", "Dependency-Track: Kubernetes Cluster ID mode (tag|tag-namespace|prefix)")
	rootCmd.PersistentFlags().String(internal.ConfigKeyDependencyTrackDtrackParentProjectAnnotationKey, "", "Dependency-Track: kubernetes annotation-key for setting parent project")
	rootCmd.PersistentFlags().String(internal.ConfigKeyDependencyTrackDtrackProjectNameAnnotationKey, "", "Dependency-Track: kubernetes annotation-key for setting custom project name")
	rootCmd.PersistentFlags().Bool(internal.ConfigKeyDependencyTrackUseShortName, false, "Dependency-Track: use short image name (without registry) for project names")
	rootCmd.PersistentFlags().Bool(internal.ConfigKeyDependencyTrackManageProjectActiveStatus, false, "Dependency-Track: manage project active/isLatest status based on running pods. When enabled, orphaned projects are deactivated instead of deleted (the global --delete-orphan-images flag is bypassed for dtrack). Requires a parent project (--dtrack-parent-project-annotation-key or --dtrack-default-parent-project).")
	rootCmd.PersistentFlags().String(internal.ConfigKeyKubernetesClusterId, "default", "Kubernetes Cluster ID")
	rootCmd.PersistentFlags().String(internal.ConfigKeyJobImage, "", "Custom Job-Image")
	rootCmd.PersistentFlags().String(internal.ConfigKeyJobImagePullSecret, "", "Custom Job-Image-Pull-Secret")
	rootCmd.PersistentFlags().String(internal.ConfigKeyFallbackPullSecret, "", "Fallback-Pull-Secret")
	rootCmd.PersistentFlags().StringSlice(internal.ConfigKeyRegistryProxy, []string{}, "Registry-Proxy")
	rootCmd.PersistentFlags().Int64(internal.ConfigKeyJobTimeout, 60*60, "Job-Timeout")
	rootCmd.PersistentFlags().String(internal.ConfigKeyOciRegistry, "", "OCI-Registry")
	rootCmd.PersistentFlags().String(internal.ConfigKeyOciUser, "", "OCI-User")
	rootCmd.PersistentFlags().String(internal.ConfigKeyOciToken, "", "OCI-Token")
	rootCmd.PersistentFlags().String(internal.ConfigKeyFormatVersion, "", syft.FormatVersionHelp())
	rootCmd.PersistentFlags().Bool(internal.ConfigKeyStripCpes, false, "Strip CPE attributes from all components in generated SBOMs. Disables Syft CPE generation and removes cataloger-sourced CPEs.")
	rootCmd.PersistentFlags().Bool(internal.ConfigKeyFetchOciAttestations, false, "Fetch additional CycloneDX SBOMs from OCI attestations")
	rootCmd.PersistentFlags().Bool(internal.ConfigKeyInsecureHttpRegistry, false, "Use HTTP instead of HTTPS for fetching data from registry (OCI)")
	rootCmd.PersistentFlags().StringSlice(internal.ConfigKeyAnonymousRegistries, []string{}, "Registry hosts to scan anonymously, ignoring any pull-secret credentials for these hosts")
	rootCmd.PersistentFlags().String(internal.ConfigKeyDtrackTemplatedProjectName, "", "The default project name in DTrack using go template. Please check documentation about available variables.")
	rootCmd.PersistentFlags().StringSlice(internal.ConfigKeyDtrackTemplatedTags, []string{}, "Go templates of additional DTrack project tags (e.g. 'image-tag={{.Tag}}'), with the same variables as the project name template. Empty results are skipped.")
	rootCmd.PersistentFlags().Bool(internal.ConfigKeyDtrackDeploymentHistory, false, "Track deployment timestamps as ISO-8601 intervals in DTrack project properties as well as a persistent `kubernetes-cluster-id` tag in the project.")
	rootCmd.PersistentFlags().String(internal.ConfigKeyDtrackDeploymentGapTolerance, "2m", "Dependency-Track: maximum gap between the end of a closed deployment interval and the start of a new pod for the project to continue that interval instead of recording a redeployment (e.g. on pod restarts or Recreate rollouts). 0s disables merging. Only used with --dtrack-deployment-history.")
	rootCmd.PersistentFlags().StringSlice(internal.ConfigKeySyftCatalogers, []string{}, "Syft cataloger selection expressions (e.g. 'golang,javascript' to select only those, '+sbom-cataloger' to add, or '-java-archive-cataloger' to remove from defaults).")
	rootCmd.PersistentFlags().StringSlice(internal.ConfigKeySyftScopeRules, []string{}, "Syft cataloger scope rules in format 'scope:catalogers' (e.g. 'application:os,alpine' to apply to specific scopes). The scope is obtained from SBOM attestations (only if `--fetch-oci-attestations` is specified).")
	rootCmd.PersistentFlags().String(internal.ConfigKeyReconcileInterval, "0s", "Interval at which running pods are reconciled against configured targets to heal external drift in informer mode (e.g. 30m, 1h). 0s disables periodic reconciliation.")
	return rootCmd
}

func printVersion() {
	logrus.Info(fmt.Sprintf("Version: %s", Version))
	logrus.Info(fmt.Sprintf("Commit: %s", Commit))
	logrus.Info(fmt.Sprintf("Built at: %s", Date))
	logrus.Info(fmt.Sprintf("Built by: %s", BuiltBy))
	logrus.Info(fmt.Sprintf("Go Version: %s", runtime.Version()))
}

func health(w http.ResponseWriter, req *http.Request) {
	w.WriteHeader(200)
	_, err := fmt.Fprint(w, "Running!")
	if err != nil {
		logrus.WithError(err).Error("Failed to write response for health check")
	}
}

// validateFormatVersion resolves the format-version and validates it against
// the pinned Syft library.  It returns a deterministic actionable error when
// the version is unsupported.  Non-version-aware formats (json, text …)
// are accepted without error since versioning is only a CycloneDX / SPDX concern.
func validateFormatVersion(format, formatVersion string) error {
	// First check for CycloneDX family.
	fv := syft.ResolveCycloneDXFormatVersion(formatVersion)
	if fv.Family != "" {
		if fv.Err != nil {
			return fv.Err // unsupported CycloneDX version
		}
		return nil // valid CycloneDX alias or version
	}

	// Then check for SPDX family.
	spdxFv := syft.ResolveSPDXFormatVersion(formatVersion)
	if spdxFv.Family != "" {
		if spdxFv.Err != nil {
			return spdxFv.Err // unsupported SPDX version
		}
		// When a version-like string was explicitly provided (not an alias),
		// validate it against the user's requested format family.
		// E.g. "3.0" resolves to spdxjson; if the user asked for "spdx"
		// (tag-value), ValidateSPDXFormatVersion catches that 3.0 is not
		// supported by tag-value.  Shared versions (2.2, 2.3) pass because
		// they belong to both families.  Alias-only requests (no explicit
		// version string) pass through without per-family validation.
		if syft.IsVersionLike(formatVersion) {
			if userFamily := syft.ResolveSPDXFormatVersion(format).Family; userFamily != "" {
				if err := syft.ValidateSPDXFormatVersion(userFamily, spdxFv.Version); err != nil {
					return err
				}
			}
		}
		return nil // valid SPDX alias or version
	}

	return nil // not a version-aware format — no validation needed
}

func main() {
	rootCmd := newRootCmd()
	if err := rootCmd.Execute(); err != nil {
		panic(err)
	}
}

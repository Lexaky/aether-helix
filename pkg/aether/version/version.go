package version

// Version is the single-source product release version, kept in sync with the repo-root VERSION file
// and overridable at build time via:
//
//	-ldflags "-X proto-lab/pkg/aether/version.Version=<ver>"
var Version = "8.3.0"

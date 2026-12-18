package sbom

import (
	"os"
	"path/filepath"
	"strings"
)

// Hints explain why an SBOM may be missing a whole ecosystem, and the one-step fix.

// hasFile reports whether any of the names exists under root (build output and VCS folders skipped).
func hasFile(root string, names ...string) bool {
	found := false
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if found {
			return filepath.SkipAll
		}
		if err != nil {
			return nil // unreadable entry: keep looking elsewhere
		}
		if d.IsDir() && (d.Name() == "target" || d.Name() == "build" || d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == ".gradle") {
			return filepath.SkipDir
		}
		for _, n := range names {
			if d.Name() == n {
				found = true
			}
		}
		return nil
	})
	return found
}

func sbomHas(sbomPath, purlPrefix string) bool {
	raw, err := os.ReadFile(sbomPath)
	return err == nil && strings.Contains(string(raw), purlPrefix)
}

// RustHint: plain Rust binaries do not record their dependencies, so an image built from a
// Cargo project shows no crates unless the binary was built with cargo-auditable.
func RustHint(context, sbomPath string) string {
	if !hasFile(context, "Cargo.lock") || sbomHas(sbomPath, "pkg:cargo/") {
		return ""
	}
	return "warning: the build has a Cargo.lock but the image shows no Rust crates. Plain Rust binaries do not\n" +
		"record their dependencies. Build with cargo-auditable so they can be checked:\n" +
		"  RUN cargo install cargo-auditable --locked && cargo auditable build --release"
}

// GradleHint: build.gradle files list dependencies but not the resolved versions; SBOM tools read
// Gradle's lock file instead, which most Android and Kotlin projects do not enable.
func GradleHint(dir, sbomPath string) string {
	if !hasFile(dir, "build.gradle", "build.gradle.kts") || hasFile(dir, "gradle.lockfile") || sbomHas(sbomPath, "pkg:maven/") {
		return ""
	}
	return "warning: this is a Gradle project (Android/Kotlin/Java) without dependency locking, so its libraries\n" +
		"are not in the SBOM. Turn on locking once and commit the lock file:\n" +
		"  add to build.gradle(.kts):  dependencyLocking { lockAllConfigurations() }\n" +
		"  then run:                   ./gradlew dependencies --write-locks"
}

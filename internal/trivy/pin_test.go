package trivy

import (
	"net/url"
	"regexp"
	"testing"
)

func TestPinnedAssets(t *testing.T) {
	if Version != "0.77.0" {
		t.Fatalf("version = %q, want 0.77.0", Version)
	}
	digest := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for _, tc := range []struct {
		arch string
		want Asset
	}{
		{"amd64", Asset{Name: "trivy_0.77.0_Linux-64bit.tar.gz", URL: "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz", ArchiveSHA256: "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6", BinarySHA256: "ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37"}},
		{"arm64", Asset{Name: "trivy_0.77.0_Linux-ARM64.tar.gz", URL: "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-ARM64.tar.gz", ArchiveSHA256: "fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595", BinarySHA256: "e6534bc9ee81c177b0c780eb555fa738e76f5d3206a359ae3493f2c1b3721c2c"}},
	} {
		t.Run(tc.arch, func(t *testing.T) {
			got, err := PinnedAsset(tc.arch)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("asset = %+v, want %+v", got, tc.want)
			}
			u, err := url.Parse(got.URL)
			if err != nil {
				t.Fatal(err)
			}
			if u.Scheme != "https" || u.Host != "github.com" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "/aquasecurity/trivy/releases/download/v0.77.0/"+got.Name {
				t.Errorf("invalid pinned release URL %q", got.URL)
			}
			if !digest.MatchString(got.ArchiveSHA256) || !digest.MatchString(got.BinarySHA256) {
				t.Error("digests must be 64 lowercase hex characters")
			}
		})
	}
	for _, arch := range []string{"386", "", "AMD64", "aarch64", "../amd64"} {
		t.Run("unsupported/"+arch, func(t *testing.T) {
			got, err := PinnedAsset(arch)
			if err == nil || got != (Asset{}) {
				t.Errorf("accepted unsupported architecture %q: %+v, %v", arch, got, err)
			}
		})
	}
}

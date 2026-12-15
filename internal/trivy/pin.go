package trivy

import "errors"

const Version = "0.77.0"

type Asset struct {
	Name          string
	URL           string
	ArchiveSHA256 string
	BinarySHA256  string
}

// PinnedAsset pins https://github.com/aquasecurity/trivy/releases/tag/v0.77.0.
// In WSL, both HTTPS archives matched the release checksums and plan; each
// contained one regular executable named trivy, extracted and SHA-256 hashed.
func PinnedAsset(arch string) (Asset, error) {
	const base = "https://github.com/aquasecurity/trivy/releases/download/v" + Version + "/"
	switch arch {
	case "amd64":
		const name = "trivy_0.77.0_Linux-64bit.tar.gz"
		return Asset{
			Name:          name,
			URL:           base + name,
			ArchiveSHA256: "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6",
			BinarySHA256:  "ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37",
		}, nil
	case "arm64":
		const name = "trivy_0.77.0_Linux-ARM64.tar.gz"
		return Asset{
			Name:          name,
			URL:           base + name,
			ArchiveSHA256: "fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595",
			BinarySHA256:  "e6534bc9ee81c177b0c780eb555fa738e76f5d3206a359ae3493f2c1b3721c2c",
		}, nil
	default:
		return Asset{}, errors.New("unsupported trivy architecture")
	}
}

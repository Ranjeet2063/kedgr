package setup

import (
	"strings"
	"testing"
)

func TestParseFactsDockerBuild(t *testing.T) {
	for _, tc := range []struct {
		name, version, line string
		ok                  bool
		commit, platform    string
	}{
		{"build", "29.9.3", `docker_build="6a43e3d" "Docker Engine - Community"`, true, "6a43e3d", "Docker Engine - Community"},
		{"empty parts", "29.9.3", `docker_build="" ""`, true, "", ""},
		{"missing", "29.9.3", "", false, "", ""},
		{"one value", "29.9.3", `docker_build="6a43e3d"`, false, "", ""},
		{"bare words", "29.9.3", `docker_build=6a43e3d Community`, false, "", ""},
		{"semicolon", "29.9.3", `docker_build="bad;commit" ""`, false, "", ""},
		{"extra value", "29.9.3", `docker_build="" "" "extra"`, false, "", ""},
		{"trailing junk", "29.9.3", `docker_build="" "" junk`, false, "", ""},
		{"null", "29.9.3", `docker_build=null ""`, false, "", ""},
		{"platform control", "29.9.3", `docker_build="" "bad\u001b"`, false, "", ""},
		{"platform backslash", "29.9.3", `docker_build="6a43e3d" "Docker Engine\\Community"`, false, "", ""},
		{"platform punctuation", "29.9.3", `docker_build="" "bad;platform"`, false, "", ""},
		{"long commit", "29.9.3", `docker_build="` + strings.Repeat("a", 81) + `" ""`, false, "", ""},
		{"bad version", "29.9.3;bad", `docker_build="" ""`, false, "", ""},
		{"missing version", "", `docker_build="" ""`, false, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := ParseFacts("docker_version=" + tc.version + "\n" + tc.line)
			b, ok := f.DockerBuild()
			if ok != tc.ok {
				t.Fatalf("DockerBuild() = %+v, %v, want readable %v", b, ok, tc.ok)
			}
			if tc.ok && (!f.DockerBuildRead || b != (DockerBuild{tc.version, tc.commit, tc.platform})) {
				t.Fatalf("facts = %+v, build = %+v", f, b)
			}
		})
	}
}

func TestDockerBuildString(t *testing.T) {
	for _, tc := range []struct {
		build DockerBuild
		want  string
	}{
		{DockerBuild{"29.10.2", "6a43e3d", "Docker Engine - Community"}, "29.10.2 (6a43e3d, Docker Engine - Community)"},
		{DockerBuild{"29.10.2", "6a43e3d", ""}, "29.10.2 (6a43e3d)"},
		{DockerBuild{"29.10.2", "", "Community"}, "29.10.2 (Community)"},
		{DockerBuild{"29.10.2", "", ""}, "29.10.2"},
	} {
		if got := tc.build.String(); got != tc.want {
			t.Errorf("String() = %q, want %q", got, tc.want)
		}
	}
}

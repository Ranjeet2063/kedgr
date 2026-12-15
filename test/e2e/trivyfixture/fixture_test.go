package trivyfixture_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFixtureBuildDoesNotChangeOrdinaryBinary(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var requests atomic.Int64
	fixtureTime := "2090-01-02T01:00:00Z"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		fmt.Fprint(w, fixtureTime)
	}))
	t.Cleanup(server.Close)
	write := func(name, body string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write("go.mod", "module kedgr/fixtureprobe\n\ngo 1.25.8\n\nrequire kedgr v0.0.0\nreplace kedgr => "+strconv.Quote(filepath.ToSlash(root))+"\n")
	write("main.go", `package main
import ("encoding/json"; "os"; "kedgr/internal/trivy")
func main() { a, e := trivy.PinnedAsset("amd64"); if e != nil { panic(e) }; if e := json.NewEncoder(os.Stdout).Encode(struct{Now string; Asset trivy.Asset}{trivy.Now().UTC().Format("2006-01-02T15:04:05Z"), a}); e != nil { panic(e) } }
`)
	replace := map[string]string{}
	for _, name := range []string{"clock.go", "pin.go"} {
		body, err := os.ReadFile(name + ".txt")
		if err != nil {
			t.Fatal(err)
		}
		text := strings.NewReplacer("@CLOCK_URL@", server.URL, "@ASSET_URL@", server.URL+"/trivy.tar.gz", "@ARCHIVE_SHA@", strings.Repeat("a", 64), "@BINARY_SHA@", strings.Repeat("b", 64)).Replace(string(body))
		replace[filepath.Join(root, "internal", "trivy", name)] = write(name+".overlay", text)
	}
	data, err := json.Marshal(map[string]any{"Replace": replace})
	if err != nil {
		t.Fatal(err)
	}
	overlay := write("overlay.json", string(data))
	type observation struct {
		Now   string
		Asset struct{ URL, ArchiveSHA256, BinarySHA256 string }
	}
	for _, fixture := range []bool{false, true, false} {
		label := fmt.Sprintf("fixture-%t", fixture)
		bin := filepath.Join(dir, label+".exe")
		args := []string{"build", "-race=false", "-mod=mod", "-buildvcs=false", "-o", bin}
		if fixture {
			args = append(args, "-overlay", overlay)
		}
		args = append(args, ".")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		cmd := exec.CommandContext(ctx, "go", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		out, buildErr := cmd.CombinedOutput()
		cancel()
		if buildErr != nil {
			t.Fatalf("%s build: %v\n%s", label, buildErr, out)
		}
		before := requests.Load()
		out, err := exec.Command(bin).CombinedOutput()
		if err != nil {
			t.Fatalf("%s run: %v\n%s", label, err, out)
		}
		var got observation
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatal(err)
		}
		if fixture {
			if got.Now != fixtureTime || got.Asset.URL != server.URL+"/trivy.tar.gz" || got.Asset.ArchiveSHA256 != strings.Repeat("a", 64) || got.Asset.BinarySHA256 != strings.Repeat("b", 64) || requests.Load() <= before {
				t.Fatalf("fixture did not use controlled clock and assets: %s", out)
			}
		} else if got.Now == fixtureTime || !strings.HasPrefix(got.Asset.URL, "https://github.com/aquasecurity/trivy/") || requests.Load() != before {
			t.Fatalf("ordinary build accessed fixture: %s", out)
		}
	}
}

//go:build linux

package trivy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestRealTrivySmoke(t *testing.T) {
	bin := os.Getenv("KEDGR_TEST_TRIVY_BIN")
	socket := os.Getenv("KEDGR_DOCKER_SOCKET")
	if os.Getenv("KEDGR_TEST_REAL_TRIVY") != "1" || !filepath.IsAbs(bin) || !validUnixSocketURI(socket) {
		t.Skip("set KEDGR_TEST_REAL_TRIVY=1, KEDGR_TEST_TRIVY_BIN to an absolute pinned v0.77.0 binary path, and KEDGR_DOCKER_SOCKET to a unix:// socket")
	}
	asset, err := PinnedAsset(runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(bin)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.New()
	_, copyErr := io.Copy(hash, f)
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil {
		t.Fatalf("hash binary: read=%v close=%v", copyErr, closeErr)
	}
	if got := hex.EncodeToString(hash.Sum(nil)); got != asset.BinarySHA256 {
		t.Fatalf("binary SHA-256 = %s, want %s; refusing to execute", got, asset.BinarySHA256)
	}

	id := realTrivyImage(t, socket)
	r := Runner{
		Socket:   socket,
		Dir:      filepath.Join(t.TempDir(), "scanner"),
		extraEnv: []string{"KEDGR_TEST_TRIVY_BIN=" + bin},
	}
	t.Cleanup(func() {
		entries, err := os.ReadDir(filepath.Join(r.Dir, "tmp"))
		if err != nil || len(entries) != 0 {
			t.Errorf("private tmp root: entries=%v error=%v, want empty", entries, err)
		}
	})
	ctx := t.Context()
	started := time.Now()
	err = r.Update(ctx)
	t.Logf("DB update duration: %s", time.Since(started))
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	started = time.Now()
	findings, err := r.Scan(ctx, id)
	t.Logf("scan duration: %s", time.Since(started))
	if err != nil {
		t.Fatalf("Scan(%s): %v", id, err)
	}
	// Scan calls ParseImage with id; success proves the report's identity matched.
	if findings == nil {
		t.Fatal("Scan returned no accepted report")
	}
	t.Logf("accepted report for %s: %d findings", id, len(findings))
	var cacheBytes int64
	err = filepath.WalkDir(filepath.Join(r.Dir, "cache"), func(_ string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type().IsRegular() {
			info, err := entry.Info()
			if err != nil {
				return err
			}
			cacheBytes += info.Size()
		}
		return nil
	})
	if err != nil {
		t.Fatalf("measure cache: %v", err)
	}
	t.Logf("cache size: %d bytes", cacheBytes)
}

func realTrivyImage(t *testing.T, socket string) string {
	t.Helper()
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", strings.TrimPrefix(socket, "unix://"))
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://docker/images/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("list local images: %v", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			t.Errorf("close image listing: %v", err)
		}
	}()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list local images: HTTP %d", resp.StatusCode)
	}
	var images []struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&images); err != nil {
		t.Fatalf("decode local images: %v", err)
	}
	for _, image := range images {
		if imageDigest.MatchString(image.ID) {
			return image.ID
		}
	}
	t.Skip("Docker daemon has no local image with a full image ID; smoke never pulls")
	return ""
}

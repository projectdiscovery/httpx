package runner

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

// A page the browser cannot load in time has no screenshot, so it must not
// leave an empty image, a path to one or an index entry behind.
func TestFailedScreenshotIsNotStored(t *testing.T) {
	if _, ok := launcher.LookPath(); !ok {
		t.Skip("chrome is not installed")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/slow" && req.Header.Get("Sec-Fetch-Mode") == "navigate" {
			<-req.Context().Done()
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<h1>page</h1>"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	results := probe(t, &Options{
		Screenshot:               true,
		UseInstalledChrome:       true,
		ScreenshotTimeout:        3 * time.Second,
		StoreResponseDir:         dir,
		StoreVisionReconClusters: true,
	}, srv.URL+"/fast", srv.URL+"/slow")

	require.Len(t, results, 2)
	for _, result := range results {
		if strings.HasSuffix(result.URL, "/slow") {
			require.Empty(t, result.ScreenshotPath)
			require.Empty(t, result.ScreenshotPathRel)
		} else {
			require.FileExists(t, result.ScreenshotPath)
		}
		require.FileExists(t, result.StoredResponsePath)
	}

	images, err := filepath.Glob(filepath.Join(dir, "screenshot", "*", "*.png"))
	require.NoError(t, err)
	require.Len(t, images, 1)

	for _, name := range []string{
		filepath.Join("screenshot", "index_screenshot.txt"),
		filepath.Join("screenshot", "screenshot.html"),
		"vision_recon_clusters.json",
	} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		require.Contains(t, string(data), srv.URL+"/fast", name)
		require.NotContains(t, string(data), srv.URL+"/slow", name)
	}
}

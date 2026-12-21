package runner

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestResumePreservesStoredIndexes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "resumed response body")
	}))
	t.Cleanup(srv.Close)

	const (
		prevRespLine = "/prev/resp.txt http://prev.example (200 OK)\n"
		prevShotLine = "/prev/shot.png http://prev.example (200 OK)\n"
	)

	seedIndexes := func(t *testing.T, dir string) (string, string) {
		t.Helper()
		respIndex := filepath.Join(dir, "response", "index.txt")
		shotIndex := filepath.Join(dir, "screenshot", "index_screenshot.txt")
		require.NoError(t, os.MkdirAll(filepath.Dir(respIndex), 0700))
		require.NoError(t, os.MkdirAll(filepath.Dir(shotIndex), 0700))
		require.NoError(t, os.WriteFile(respIndex, []byte(prevRespLine), 0600))
		require.NoError(t, os.WriteFile(shotIndex, []byte(prevShotLine), 0600))
		return respIndex, shotIndex
	}

	t.Run("resume with resume.cfg preserves and appends indexes", func(t *testing.T) {
		t.Chdir(t.TempDir())
		require.NoError(t, os.WriteFile(DefaultResumeFile, []byte("index=0\n"), 0600))

		dir := t.TempDir()
		respIndex, shotIndex := seedIndexes(t, dir)

		options := &Options{
			Threads:          1,
			RateLimit:        10,
			Retries:          0,
			Timeout:          5,
			Delay:            -1,
			Methods:          http.MethodGet,
			NoFallbackScheme: true,
			DisableStdout:    true,
			StoreResponse:    true,
			StoreResponseDir: dir,
			Resume:           true,
			InputTargetHost:  []string{srv.URL},
		}
		require.NoError(t, options.configureResume())
		require.NoError(t, options.ValidateOptions())

		r, err := New(options)
		require.NoError(t, err)
		defer r.Close()
		r.RunEnumeration()
		require.NoError(t, r.Err())

		respData, err := os.ReadFile(respIndex)
		require.NoError(t, err)
		require.True(t, strings.HasPrefix(string(respData), prevRespLine),
			"resumed scan dropped prior response index entries: %q", string(respData))
		lines := strings.Split(strings.TrimSpace(string(respData)), "\n")
		require.Len(t, lines, 2)
		storedPath, _, ok := strings.Cut(lines[1], " "+srv.URL+" ")
		require.True(t, ok, "unexpected appended index entry: %q", lines[1])
		_, err = os.Stat(storedPath)
		require.NoError(t, err, "appended index entry points at a missing stored response")

		shotData, err := os.ReadFile(shotIndex)
		require.NoError(t, err)
		require.Equal(t, prevShotLine, string(shotData))
	})

	t.Run("resume without resume.cfg clears stale indexes", func(t *testing.T) {
		t.Chdir(t.TempDir())

		dir := t.TempDir()
		respIndex, shotIndex := seedIndexes(t, dir)

		options := &Options{
			Threads:          1,
			RateLimit:        10,
			Retries:          0,
			Timeout:          5,
			Delay:            -1,
			Methods:          http.MethodGet,
			NoFallbackScheme: true,
			DisableStdout:    true,
			StoreResponse:    true,
			StoreResponseDir: dir,
			Resume:           true,
			InputTargetHost:  []string{srv.URL},
		}
		require.NoError(t, options.configureResume())
		require.NoError(t, options.ValidateOptions())

		r, err := New(options)
		require.NoError(t, err)
		defer r.Close()
		r.RunEnumeration()
		require.NoError(t, r.Err())

		respData, err := os.ReadFile(respIndex)
		require.NoError(t, err)
		require.NotContains(t, string(respData), prevRespLine)
		lines := strings.Split(strings.TrimSpace(string(respData)), "\n")
		require.Len(t, lines, 1)
		require.Contains(t, lines[0], srv.URL)

		_, err = os.Stat(shotIndex)
		require.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("fresh scan clears stale indexes", func(t *testing.T) {
		t.Chdir(t.TempDir())

		dir := t.TempDir()
		respIndex, shotIndex := seedIndexes(t, dir)

		options := &Options{
			Threads:          1,
			RateLimit:        10,
			Retries:          0,
			Timeout:          5,
			Delay:            -1,
			Methods:          http.MethodGet,
			NoFallbackScheme: true,
			DisableStdout:    true,
			StoreResponse:    true,
			StoreResponseDir: dir,
			InputTargetHost:  []string{srv.URL},
		}
		require.NoError(t, options.ValidateOptions())

		r, err := New(options)
		require.NoError(t, err)
		defer r.Close()
		r.RunEnumeration()
		require.NoError(t, r.Err())

		respData, err := os.ReadFile(respIndex)
		require.NoError(t, err)
		require.NotContains(t, string(respData), prevRespLine)
		lines := strings.Split(strings.TrimSpace(string(respData)), "\n")
		require.Len(t, lines, 1)
		require.Contains(t, lines[0], srv.URL)

		_, err = os.Stat(shotIndex)
		require.ErrorIs(t, err, os.ErrNotExist)
	})
}

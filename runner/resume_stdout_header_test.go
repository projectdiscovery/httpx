package runner

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The stdout header belongs to this run. With -resume -md -o existing.md the
// header the file already held was treated as one this run had printed, so the
// rows on the terminal came without a table header.
func TestResumeKeepsStdoutMarkdownHeader(t *testing.T) {
	if os.Getenv("HTTPX_RESUME_HEADER_CHILD") == "1" {
		runResumeHeaderChild()
		return
	}

	dir := t.TempDir()
	outputPath := filepath.Join(dir, "out")
	prefill := "| timestamp | url |\n|---|---|\n| 2026-01-01T00:00:00Z | http://127.0.0.1 |\n"
	require.NoError(t, os.WriteFile(outputPath, []byte(prefill), 0600))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("resume header"))
	}))
	t.Cleanup(srv.Close)

	cmd := exec.Command(os.Args[0], "-test.run=^TestResumeKeepsStdoutMarkdownHeader$")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"HTTPX_RESUME_HEADER_CHILD=1",
		"HTTPX_RESUME_HEADER_MODE=md",
		"HTTPX_RESUME_HEADER_STDOUT=1",
		"HTTPX_RESUME_HEADER_TARGET="+srv.URL,
		"HTTPX_RESUME_HEADER_OUTPUT="+outputPath,
	)
	stdout, err := cmd.Output()
	require.NoError(t, err, string(stdout))

	require.Contains(t, string(stdout), "| timestamp |",
		"the resumed run printed rows without a markdown header: %q", string(stdout))

	content, err := os.ReadFile(outputPath)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(string(content), prefill),
		"the resumed run changed what the earlier run wrote: %q", string(content))
	require.NotEqual(t, prefill, string(content), "the resumed run wrote no row into the file")
}

package runner

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func runOutputScan(t *testing.T, options *Options) {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("output files"))
	}))
	t.Cleanup(srv.Close)

	options.Threads = 1
	options.RateLimit = 10
	options.Timeout = 5
	options.Methods = http.MethodGet
	options.Delay = -1
	options.NoFallbackScheme = true
	options.DisableStdout = true
	options.InputTargetHost = []string{srv.URL}
	require.NoError(t, options.ValidateOptions())

	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()
	r.RunEnumeration()
	require.NoError(t, r.Err())
}

// -json with -csv or -md on one -o path gave both writers the same file: the
// second open truncated the first writer's file and each writer then appended
// at its own offset, so a csv header and row landed inside a json line. Every
// format that writes next to another one now gets its own file.
func TestOutputFilePerFormatWhenSeveralFormatsWrite(t *testing.T) {
	tests := []struct {
		name    string
		options Options
		files   map[string]string // extension -> the first line of that format
	}{
		{
			name:    "json and csv",
			options: Options{JSONOutput: true, CSVOutput: true},
			files:   map[string]string{".json": `{"`, ".csv": "timestamp,"},
		},
		{
			name:    "json and markdown",
			options: Options{JSONOutput: true, MarkDownOutput: true},
			files:   map[string]string{".json": `{"`, ".md": "|"},
		},
		{
			name:    "csv and markdown",
			options: Options{CSVOutput: true, MarkDownOutput: true},
			files:   map[string]string{".csv": "timestamp,", ".md": "|"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := filepath.Join(t.TempDir(), "out")
			options := tt.options
			options.Output = base
			runOutputScan(t, &options)

			_, err := os.Stat(base)
			require.True(t, os.IsNotExist(err), "the plain -o path was written by a structured format")

			for ext, firstLine := range tt.files {
				content, err := os.ReadFile(base + ext)
				require.NoErrorf(t, err, "no %s output file", ext)
				require.NotEmpty(t, content, "%s output file is empty", ext)

				lines := strings.Split(strings.TrimSuffix(string(content), "\n"), "\n")
				require.Truef(t, strings.HasPrefix(lines[0], firstLine), "%s starts with another format's line: %.80q", ext, lines[0])
				if ext != ".json" {
					for _, line := range lines {
						require.Falsef(t, strings.HasPrefix(line, `{"`), "%s holds a json line: %.80q", ext, line)
					}
				}
			}
		})
	}
}

// A single structured format keeps the exact path given to -o.
func TestSingleFormatKeepsExactOutputPath(t *testing.T) {
	base := filepath.Join(t.TempDir(), "out")
	options := Options{JSONOutput: true, Output: base}
	runOutputScan(t, &options)

	content, err := os.ReadFile(base)
	require.NoError(t, err)

	line := strings.TrimSpace(string(content))
	require.True(t, strings.HasPrefix(line, `{"`), "expected a json line, got %.80q", line)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal([]byte(line), &decoded))
	require.NotEmpty(t, decoded["url"])

	_, err = os.Stat(base + ".json")
	require.True(t, os.IsNotExist(err), "-json alone must not add an extension")
}

// -oa keeps writing every format next to the -o path. The cli sets the three
// format flags for -oa, so this is the options shape a -oa scan runs with.
func TestOutputAllWritesEveryFormat(t *testing.T) {
	base := filepath.Join(t.TempDir(), "out")
	options := Options{OutputAll: true, JSONOutput: true, CSVOutput: true, MarkDownOutput: true, Output: base}
	runOutputScan(t, &options)

	for _, name := range []string{"", ".json", ".csv", ".md"} {
		info, err := os.Stat(base + name)
		require.NoErrorf(t, err, "missing %q output file", name)
		require.NotZero(t, info.Size(), "%q output file is empty", name)
	}
}

// The buffered writer is flushed when the scan ends: the last line of a scan
// belongs in the file, not in a buffer that is dropped on close.
func TestOutputFileFlushesOnClose(t *testing.T) {
	base := filepath.Join(t.TempDir(), "out")
	options := Options{JSONOutput: true, Output: base}
	runOutputScan(t, &options)

	content, err := os.ReadFile(base)
	require.NoError(t, err)
	require.True(t, strings.HasSuffix(string(content), "\n"), "the last line was left in the buffer: %q", string(content))
}

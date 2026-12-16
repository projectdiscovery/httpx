package runner

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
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

// -oa keeps writing every format next to the -o path. ParseOptions turns on
// -json and -csv for -oa, so this is the options shape a -oa scan runs with;
// the .md file comes from OutputAll itself, not from MarkDownOutput.
func TestOutputAllWritesEveryFormat(t *testing.T) {
	base := filepath.Join(t.TempDir(), "out")
	options := Options{OutputAll: true, JSONOutput: true, CSVOutput: true, Output: base}
	runOutputScan(t, &options)

	for _, name := range []string{"", ".json", ".csv", ".md"} {
		info, err := os.Stat(base + name)
		require.NoErrorf(t, err, "missing %q output file", name)
		require.NotZero(t, info.Size(), "%q output file is empty", name)
	}
}

// With more than one structured format enabled, stdout printed each enabled
// format's header and row together. It now prints the plain result line once.
func TestSeveralStructuredFormatsPrintOneStdoutFormat(t *testing.T) {
	if os.Getenv("HTTPX_STDOUT_FORMATS_CHILD") == "1" {
		runStdoutFormatsChild(t)
		return
	}

	tests := []struct {
		name    string
		formats string
	}{
		{name: "json and csv", formats: "json,csv"},
		{name: "json and markdown", formats: "json,md"},
		{name: "csv and markdown", formats: "csv,md"},
		{name: "json, csv and markdown", formats: "json,csv,md"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestSeveralStructuredFormatsPrintOneStdoutFormat$")
			cmd.Env = append(os.Environ(),
				"HTTPX_STDOUT_FORMATS_CHILD=1",
				"HTTPX_STDOUT_FORMATS="+tt.formats,
			)
			output, err := cmd.CombinedOutput()
			require.NoError(t, err, string(output))

			var lines []string
			for _, line := range strings.Split(string(output), "\n") {
				if line = strings.TrimSpace(line); line != "" && line != "PASS" {
					lines = append(lines, line)
				}
			}
			require.Len(t, lines, 1, "stdout must hold one result line: %q", string(output))
			require.Truef(t, strings.HasPrefix(lines[0], "http://127.0.0.1:1"),
				"stdout is not the plain result line: %.80q", lines[0])
			require.False(t, strings.HasPrefix(lines[0], "timestamp,"))
			require.False(t, strings.HasPrefix(lines[0], "|"))
			require.False(t, strings.HasPrefix(lines[0], `{"`))
		})
	}
}

func runStdoutFormatsChild(t *testing.T) {
	options := &Options{
		InputTargetHost:  []string{"http://127.0.0.1:1"},
		Threads:          1,
		RateLimit:        10,
		Timeout:          2,
		Delay:            -1,
		NoFallbackScheme: true,
		NoColor:          true,
		StatusCode:       true,
		Probe:            true,
	}
	for _, format := range strings.Split(os.Getenv("HTTPX_STDOUT_FORMATS"), ",") {
		switch format {
		case "json":
			options.JSONOutput = true
		case "csv":
			options.CSVOutput = true
		case "md":
			options.MarkDownOutput = true
		}
	}
	require.NoError(t, options.ValidateOptions())

	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()
	r.RunEnumeration()
	require.NoError(t, r.Err())
}

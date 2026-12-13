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

// A resumed scan appends to the output files of the earlier run. The csv
// header, its utf-8 byte order mark and the markdown header were written on
// every open, so a second run put another header row in the middle of the file,
// where a reader sees it as data.
func TestResumeDoesNotWriteHeaderTwice(t *testing.T) {
	if os.Getenv("HTTPX_RESUME_HEADER_CHILD") == "1" {
		runResumeHeaderChild()
		return
	}

	csvHeader := Result{}.CSVHeader()

	tests := []struct {
		name    string
		mode    string
		prefill string
		header  string
		// The header the resumed run has to write itself: none into a file the
		// earlier run already filled, one into an empty or missing file.
		wantHeaderLines int
		noPrefillFile   bool
	}{
		{
			name:    "csv header",
			mode:    "csv",
			prefill: csvHeader + "\n2026-01-01T00:00:00Z,null\n",
			header:  csvHeader,
		},
		{
			name:    "csv byte order mark",
			mode:    "csv-bom",
			prefill: "\xEF\xBB\xBF" + csvHeader + "\n2026-01-01T00:00:00Z,null\n",
			header:  "\xEF\xBB\xBF" + csvHeader,
		},
		{
			name:    "markdown header",
			mode:    "md",
			prefill: "| timestamp | url |\n|---|---|\n| 2026-01-01T00:00:00Z | http://127.0.0.1 |\n",
			header:  "| timestamp |",
		},
		{
			name:            "csv into an empty file",
			mode:            "csv",
			header:          csvHeader,
			wantHeaderLines: 1,
		},
		{
			name:            "markdown into a missing file",
			mode:            "md",
			header:          "| timestamp |",
			wantHeaderLines: 1,
			noPrefillFile:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			outputPath := filepath.Join(dir, "out")
			if !tt.noPrefillFile {
				require.NoError(t, os.WriteFile(outputPath, []byte(tt.prefill), 0600))
			}

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("resume header"))
			}))
			t.Cleanup(srv.Close)

			cmd := exec.Command(os.Args[0], "-test.run=^TestResumeDoesNotWriteHeaderTwice$")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"HTTPX_RESUME_HEADER_CHILD=1",
				"HTTPX_RESUME_HEADER_MODE="+tt.mode,
				"HTTPX_RESUME_HEADER_TARGET="+srv.URL,
				"HTTPX_RESUME_HEADER_OUTPUT="+outputPath,
			)
			output, err := cmd.CombinedOutput()
			require.NoError(t, err, string(output))

			content, err := os.ReadFile(outputPath)
			require.NoError(t, err)

			require.True(t, strings.HasPrefix(string(content), tt.prefill),
				"the resumed run changed what the earlier run wrote: %q", string(content))
			appended := string(content)[len(tt.prefill):]

			var headerLines, rowLines int
			for _, line := range strings.Split(appended, "\n") {
				switch {
				case strings.HasPrefix(line, tt.header):
					headerLines++
				case strings.TrimSpace(line) != "":
					rowLines++
				}
			}
			require.Equal(t, tt.wantHeaderLines, headerLines, "wrong number of headers written by the resumed run: %q", string(content))
			require.NotZero(t, rowLines, "the resumed run wrote no row: %q", string(content))
		})
	}
}

func runResumeHeaderChild() {
	options := &Options{
		InputTargetHost:  []string{os.Getenv("HTTPX_RESUME_HEADER_TARGET")},
		Output:           os.Getenv("HTTPX_RESUME_HEADER_OUTPUT"),
		Methods:          http.MethodGet,
		Threads:          1,
		RateLimit:        10,
		Timeout:          2,
		Delay:            -1,
		NoFallbackScheme: true,
		Resume:           true,
		DisableStdout:    os.Getenv("HTTPX_RESUME_HEADER_STDOUT") != "1",
	}
	switch os.Getenv("HTTPX_RESUME_HEADER_MODE") {
	case "csv":
		options.CSVOutput = true
	case "csv-bom":
		options.CSVOutput = true
		options.CSVOutputEncoding = "utf-8"
	case "md":
		options.MarkDownOutput = true
	}

	if err := options.ValidateOptions(); err != nil {
		panic(err)
	}
	r, err := New(options)
	if err != nil {
		panic(err)
	}
	defer r.Close()
	r.RunEnumeration()
	if err := r.Err(); err != nil {
		panic(err)
	}
}

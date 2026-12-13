package runner

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/require"
)

// -csvo utf-8 wrote the byte order mark into csvFile even without -o, so the
// scan stopped on a nil *os.File with "err on file write: invalid argument"
// before it printed a row. The header writer below guards that same nil file,
// and a BOM only means something as a prefix of a file.
func TestCSVOutputEncodingWithoutOutputFile(t *testing.T) {
	if os.Getenv("HTTPX_TEST_CSV_ENCODING") == "" {
		// gologger.Fatal ends the process, so the scan runs in a new one
		cmd := exec.Command(os.Args[0], "-test.run=^TestCSVOutputEncodingWithoutOutputFile$")
		cmd.Env = append(os.Environ(), "HTTPX_TEST_CSV_ENCODING=1")
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, string(output))
		require.Contains(t, string(output), "status_code", "the csv output goes to stdout")
		return
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("csv output encoding"))
	}))
	t.Cleanup(srv.Close)

	options := &Options{
		Threads:           1,
		RateLimit:         10,
		Timeout:           5,
		Methods:           http.MethodGet,
		Delay:             -1,
		CSVOutput:         true,
		CSVOutputEncoding: "utf-8",
		InputTargetHost:   []string{srv.URL},
	}
	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()
	r.RunEnumeration()
}

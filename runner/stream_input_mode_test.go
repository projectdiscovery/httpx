package runner

import (
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestStreamedInputModeParseErrorReachesTheCaller verifies that a parse error
// under -stream -im burp is recorded on Runner.InputErr so callers (and the CLI
// under -silent) do not treat the failed run as a successful exit.
func TestStreamedInputModeParseErrorReachesTheCaller(t *testing.T) {
	inputFile := filepath.Join(t.TempDir(), "invalid.xml")
	require.NoError(t, os.WriteFile(inputFile, []byte("this is not xml\n"), 0o600))

	r, err := New(&Options{
		Threads:   1,
		RateLimit: 100,
		Timeout:   5,
		Methods:   http.MethodGet,
		Delay:     -1,
		Stream:    true,
		InputFile: inputFile,
		InputMode: "burp",
	})
	require.NoError(t, err)
	defer r.Close()

	r.RunEnumeration()

	err = r.InputErr()
	require.Error(t, err, "a streamed input-mode parse error must be reported")
	require.Contains(t, err.Error(), inputFile)
	require.Contains(t, err.Error(), "could not parse input file")
}

// TestStreamedInputModeOpenErrorReachesTheCaller verifies that an unreadable
// input file under -stream -im burp is recorded on Runner.InputErr.
func TestStreamedInputModeOpenErrorReachesTheCaller(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("chmod 000 does not block owner reads on Windows or root")
	}

	inputFile := filepath.Join(t.TempDir(), "unreadable.xml")
	require.NoError(t, os.WriteFile(inputFile, []byte("<items></items>\n"), 0o000))
	t.Cleanup(func() { _ = os.Chmod(inputFile, 0o600) })

	r, err := New(&Options{
		Threads:   1,
		RateLimit: 100,
		Timeout:   5,
		Methods:   http.MethodGet,
		Delay:     -1,
		Stream:    true,
		InputFile: inputFile,
		InputMode: "burp",
	})
	require.NoError(t, err)
	defer r.Close()

	r.RunEnumeration()

	err = r.InputErr()
	require.Error(t, err, "a streamed input-mode open error must be reported")
	require.Contains(t, err.Error(), inputFile)
	require.Contains(t, err.Error(), "could not open input file")
}

package runner

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A deny entry that cannot apply, read from the default config file, must stop
// httpx: goflags returns that error from Parse and ParseOptions used to drop it,
// so the scan went on without the rule.
func TestParseOptionsStopsOnBadDenyInDefaultConfig(t *testing.T) {
	if os.Getenv("HTTPX_DEFAULT_CONFIG_CHILD") == "1" {
		os.Args = []string{os.Args[0]}
		_ = ParseOptions()
		_, _ = os.Stdout.WriteString("SURVIVED\n")
		return
	}

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("AppData", filepath.Join(home, "AppData"))
	t.Setenv("HTTPX_DEFAULT_CONFIG_CHILD", "1")

	cfgDir, err := os.UserConfigDir()
	require.NoError(t, err)
	tool := strings.TrimSuffix(filepath.Base(os.Args[0]), filepath.Ext(os.Args[0]))
	require.NoError(t, os.MkdirAll(filepath.Join(cfgDir, tool), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(cfgDir, tool, "config.yaml"), []byte("deny: 192.0.2.1,AS15169\n"), 0o600))

	out, err := exec.Command(os.Args[0], "-test.run=^TestParseOptionsStopsOnBadDenyInDefaultConfig$").CombinedOutput()
	require.Error(t, err, string(out))
	require.Contains(t, string(out), `"AS15169" is not an IP, a CIDR or a file of them`)
	require.NotContains(t, string(out), "SURVIVED")
}

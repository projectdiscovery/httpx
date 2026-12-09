package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

// -pdu uploads an existing results file. Every callback the upload forwards to
// is optional: without dashboard credentials setupOptionalAssetUpload returns
// before it sets them, which RunEnumeration guards and this entry point did
// not, so the first decoded record called a nil OnResult.
func TestDashboardUploadWithoutCredentials(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "httpx")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	build := exec.Command("go", "build", "-o", binary, ".")
	output, err := build.CombinedOutput()
	require.NoError(t, err, string(output))

	results := filepath.Join(t.TempDir(), "results.jsonl")
	require.NoError(t, os.WriteFile(results, []byte(
		"{\"url\":\"http://example.com\",\"status_code\":200}\n"+
			"{\"url\":\"https://example.com\",\"status_code\":301}\n"), 0o600))

	// a bare environment, so no credentials and no forced upload decide the
	// branch the child takes
	home := t.TempDir()
	cmd := exec.Command(binary, "-pdu", results)
	cmd.Env = []string{
		"HOME=" + home,
		"USERPROFILE=" + home,
		"APPDATA=" + home,
		"XDG_CONFIG_HOME=" + filepath.Join(home, ".config"),
	}
	if runtime.GOOS == "windows" {
		cmd.Env = append(cmd.Env, "SystemRoot="+os.Getenv("SystemRoot"))
	}

	output, err = cmd.CombinedOutput()
	require.NoError(t, err, string(output))
	require.NotContains(t, string(output), "panic")
	require.Contains(t, string(output), "UI Dashboard is disabled", "the upload entry ran without a dashboard")
}

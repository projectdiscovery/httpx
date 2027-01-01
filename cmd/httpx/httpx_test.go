package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

// -pdu uploads an existing results file. Without dashboard credentials,
// setupOptionalAssetUpload must still attempt dashboard initialization for -pdu
// and exit non-zero instead of silently succeeding or calling a nil OnResult.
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
	require.Error(t, err, string(output))
	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr)
	require.NotEqual(t, 0, exitErr.ExitCode())
	require.NotContains(t, string(output), "panic")
	require.NotContains(t, string(output), "UI Dashboard is disabled")
	require.Contains(t, string(output), "To view results in UI dashboard")
}

// -stream -im burp must exit non-zero when the input file cannot be parsed,
// even when -silent suppresses non-fatal log lines.
func TestStreamInputModeParseErrorExitsNonZero(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "httpx")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	build := exec.Command("go", "build", "-o", binary, ".")
	output, err := build.CombinedOutput()
	require.NoError(t, err, string(output))

	badXML := filepath.Join(t.TempDir(), "input.xml")
	require.NoError(t, os.WriteFile(badXML, []byte("this is not xml\n"), 0o600))

	home := t.TempDir()
	cmd := exec.Command(binary, "-stream", "-im", "burp", "-l", badXML, "-silent")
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
	require.Error(t, err, string(output))
	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr)
	require.NotEqual(t, 0, exitErr.ExitCode())
}

// lane-fa3ff905 ci probe 2027-01-01 (harmless marker; reverted in the next commit)

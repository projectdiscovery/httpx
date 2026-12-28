package fileutil

import (
	"bufio"
	"errors"
	"fmt"

	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/projectdiscovery/httpx/common/stringz"
	fileutil "github.com/projectdiscovery/utils/file"
)

// HasStdin determines if the user has piped input
func HasStdin() bool {
	stat, err := os.Stdin.Stat()
	if err != nil {
		return false
	}

	mode := stat.Mode()

	isPipedFromChrDev := (mode & os.ModeCharDevice) == 0
	isPipedFromFIFO := (mode & os.ModeNamedPipe) != 0

	return isPipedFromChrDev || isPipedFromFIFO
}

// LoadFile content to slice
func LoadFile(filename string) (lines []string) {
	f, err := os.Open(filename)
	if err != nil {
		return
	}
	defer f.Close() //nolint
	s := bufio.NewScanner(f)
	for s.Scan() {
		lines = append(lines, s.Text())
	}

	return
}

// ListFilesWithPattern in a root folder
func ListFilesWithPattern(rootpattern string) ([]string, error) {
	files, err := filepath.Glob(rootpattern)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("no files found")
	}
	return files, nil
}

// FileNameIsGlob check if the filanem is a pattern
func FileNameIsGlob(pattern string) bool {
	_, err := regexp.Compile(pattern)
	return err == nil
}

// LoadCidrsFromSliceOrFileWithMaxRecursion reads a comma separated list of IPs
// and CIDRs, or a file holding one per line, and returns an error naming an
// entry that is neither. A value that cannot apply must not be dropped: a scan
// would then probe what the user asked it to leave alone.
func LoadCidrsFromSliceOrFileWithMaxRecursion(option string, splitchar string, maxRecursion int) (networkList []string, err error) {
	if maxRecursion < 0 {
		return nil, errors.New("files are nested too deeply")
	}
	items := stringz.SplitByCharAndTrimSpace(option, splitchar)
	for _, item := range items {
		switch {
		case item == "":
			continue
		case splitchar == "\n" && strings.HasPrefix(item, "#"):
			// a comment line in a list file
			continue
		case net.ParseIP(item) != nil:
			networkList = append(networkList, item)
		case isCIDR(item):
			networkList = append(networkList, item)
		case fileutil.FileExists(item):
			filedata, readErr := os.ReadFile(item)
			if readErr != nil {
				return nil, fmt.Errorf("could not read %q: %w", item, readErr)
			}
			fromFile, fileErr := LoadCidrsFromSliceOrFileWithMaxRecursion(string(filedata), "\n", maxRecursion-1)
			if fileErr != nil {
				return nil, fmt.Errorf("in %q: %w", item, fileErr)
			}
			networkList = append(networkList, fromFile...)
		default:
			return nil, fmt.Errorf("%q is not an IP, a CIDR or a file of them", item)
		}
	}

	return networkList, nil
}

// isCIDR reports whether value is an address in CIDR notation.
func isCIDR(value string) bool {
	_, _, err := net.ParseCIDR(value)
	return err == nil
}

func AbsPathOrDefault(p string) string {
	if absPath, err := filepath.Abs(p); err == nil {
		return absPath
	}
	return p
}

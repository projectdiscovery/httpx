package fileutil

import (
	"bufio"
	"errors"
	"fmt"

	"net"
	"os"
	"path/filepath"
	"regexp"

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

func LoadCidrsFromSliceOrFileWithMaxRecursion(option string, splitchar string, maxRecursion int) (networkList []string) {
	networkList, _ = LoadCidrsFromSliceOrFileWithMaxRecursionStrict(option, splitchar, maxRecursion)
	return
}

// LoadCidrsFromSliceOrFileWithMaxRecursionStrict resolves IPs, CIDRs and files
// like LoadCidrsFromSliceOrFileWithMaxRecursion, but reports entries that
// cannot be applied instead of silently dropping them.
func LoadCidrsFromSliceOrFileWithMaxRecursionStrict(option string, splitchar string, maxRecursion int) (networkList []string, err error) {
	if maxRecursion < 0 {
		return nil, errors.New("maximum file nesting depth exceeded")
	}
	items := stringz.SplitByCharAndTrimSpace(option, splitchar)
	for _, item := range items {
		if item == "" {
			continue
		}
		if net.ParseIP(item) != nil {
			networkList = append(networkList, item)
		} else if _, _, err := net.ParseCIDR(item); err == nil {
			networkList = append(networkList, item)
		} else if fileutil.FileExists(item) {
			filedata, readErr := os.ReadFile(item)
			if readErr != nil {
				return networkList, fmt.Errorf("could not read %s: %w", item, readErr)
			}
			if len(filedata) > 0 {
				if maxRecursion == 0 {
					return networkList, fmt.Errorf("could not apply %q: maximum file nesting depth exceeded", item)
				}
				nested, nestedErr := LoadCidrsFromSliceOrFileWithMaxRecursionStrict(string(filedata), "\n", maxRecursion-1)
				networkList = append(networkList, nested...)
				if nestedErr != nil {
					return networkList, nestedErr
				}
			}
		} else {
			return networkList, fmt.Errorf("could not apply %q: expected an IP, CIDR, or existing file", item)
		}
	}

	return networkList, nil
}

func AbsPathOrDefault(p string) string {
	if absPath, err := filepath.Abs(p); err == nil {
		return absPath
	}
	return p
}

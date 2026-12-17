package runner

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"
	"time"

	"github.com/gocarina/gocsv"
	"github.com/stretchr/testify/require"
)

// legacyCSVRow is the row builder this change replaces: gocsv marshals the
// struct, encoding/csv parses the line back into fields to apply the injection
// guard, and a csv.Writer writes it again. The new builder has to produce
// exactly these bytes.
func legacyCSVRow(r Result, scanopts *ScanOptions) string {
	if scanopts != nil && len(r.ResponseBody) > scanopts.MaxResponseBodySizeToSave {
		r.ResponseBody = r.ResponseBody[:scanopts.MaxResponseBodySizeToSave]
	}

	row, err := gocsv.MarshalStringWithoutHeaders([]Result{r})
	if err != nil {
		return ""
	}
	records, err := csv.NewReader(strings.NewReader(row)).ReadAll()
	if err != nil || len(records) == 0 {
		return row
	}

	buf := &bytes.Buffer{}
	writer := csv.NewWriter(buf)
	for _, record := range records {
		for i, field := range record {
			if len(field) > 0 {
				firstChar := field[0]
				if (firstChar == '=' || firstChar == '+' || firstChar == '-' || firstChar == '@') && !csvPlainNumber.MatchString(field) {
					record[i] = "'" + field
				}
			}
		}
		_ = writer.Write(record)
	}
	writer.Flush()
	return strings.TrimSpace(buf.String())
}

func legacyCSVHeader() string {
	header, err := gocsv.MarshalString([]Result{})
	if err != nil {
		return ""
	}
	return strings.TrimSpace(header)
}

func csvEquivalenceCases() map[string]Result {
	body := strings.Repeat("body line\n", 50)
	return map[string]Result{
		"empty result": {},
		"full result": {
			Timestamp:          time.Date(2026, 12, 13, 12, 0, 0, 123456789, time.UTC),
			URL:                "https://example.com/path?q=1",
			Input:              "example.com",
			Title:              "Example",
			Scheme:             "https",
			Method:             "GET",
			Host:               "example.com",
			HostIP:             "93.184.216.34",
			StatusCode:         200,
			ContentLength:      1234,
			Words:              42,
			Lines:              7,
			Failed:             false,
			Technologies:       []string{"Nginx", "PHP:8.1"},
			A:                  []string{"93.184.216.34"},
			AAAA:               []string{"2606:2800:220:1:248:1893:25c8:1946"},
			ChainStatusCodes:   []int{301, 200},
			ResponseBody:       body,
			BodyPreview:        "preview",
			WordPress:          &WordPressInfo{Plugins: []string{"akismet", "jetpack"}, Themes: []string{"twentytwentyfour"}},
			StoredResponsePath: "/tmp/out/response/example.com/abc.txt",
			// The json-encoded columns: a struct slice, bytes and a non-nil
			// struct, so those paths are compared with gocsv too.
			LinkRequest:     []NetworkRequest{{Method: "GET", URL: "https://example.com/next"}},
			CPE:             []CPEInfo{{CPE: "cpe:/a:nginx:nginx"}},
			ScreenshotBytes: []byte("png bytes"),
		},
		"nil slices and maps": {
			URL:              "https://example.com/",
			LinkRequest:      nil,
			ExtractRegex:     nil,
			ChainStatusCodes: nil,
			Resolvers:        nil,
			WordPress:        &WordPressInfo{},
		},
		"nil nested struct": {
			URL:       "https://example.com/",
			WordPress: nil,
		},
		"csv metacharacters": {
			URL:         "https://example.com/a,b",
			Title:       `quote " and , comma`,
			BodyPreview: "first\nsecond",
			Generator:   "tab\there",
			WebServer:   " spaced ",
			ContentType: "text/html; charset=utf-8",
		},
		"crlf in a cell": {
			URL:         "https://example.com/",
			BodyPreview: "first\r\nsecond",
			Title:       "crlf\r\nonly",
		},
		"lone cr in a cell": {
			URL:         "https://example.com/",
			BodyPreview: "first\rsecond",
			Title:       "trailing cr\r",
		},
		"timestamp that cannot marshal": {
			URL:       "https://example.com/",
			Timestamp: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC),
		},
		"formula leads": {
			URL:                "https://example.com/",
			Title:              "=cmd|' /C calc'!A0",
			Generator:          "+1+1",
			WebServer:          "@SUM(A1)",
			FavIconMMH3:        "-1522510080",
			ResponseTime:       "1.5ms",
			StoredResponsePath: "-not-a-number",
		},
		"unicode": {
			URL:       "https://example.com/ünïcode",
			Title:     "日本語のタイトル",
			WebServer: "nginx/1.2 ünïcode",
		},
		"zero values kept": {
			URL:           "https://example.com/",
			StatusCode:    0,
			Words:         0,
			Failed:        true,
			CDN:           false,
			ContentLength: 0,
		},
		"nested slices": {
			URL:          "https://example.com/",
			CPE:          nil,
			Hashes:       map[string]any{"sha256": "abc"},
			Extracts:     map[string][]string{"emails": {"a@example.com"}},
			Technologies: []string{},
		},
	}
}

// The one-pass row builder must be byte for byte what gocsv produced.
func TestCSVRowMatchesGocsv(t *testing.T) {
	scanopts := &ScanOptions{MaxResponseBodySizeToSave: 200}
	for name, result := range csvEquivalenceCases() {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, legacyCSVRow(result, scanopts), result.CSVRow(scanopts))
		})
	}
}

func TestCSVHeaderMatchesGocsv(t *testing.T) {
	require.Equal(t, legacyCSVHeader(), Result{}.CSVHeader())
}

// Spreadsheets strip leading whitespace before checking for a formula, so the
// guard must look past it too.
func TestCSVRowGuardsLeadingWhitespaceFormulas(t *testing.T) {
	header, err := csv.NewReader(strings.NewReader(Result{}.CSVHeader())).Read()
	require.NoError(t, err)
	titleIndex := -1
	for i, name := range header {
		if name == "title" {
			titleIndex = i
			break
		}
	}
	require.NotEqual(t, -1, titleIndex)

	cases := []struct {
		name string
		cell string
		want string
	}{
		{"tab before equals", "\t=cmd|' /C calc'!A0", "'\t=cmd|' /C calc'!A0"},
		{"carriage return before plus", "\r+1+1", "'\r+1+1"},
		{"space before minus", " -1+1", "' -1+1"},
		{"newline before at", "\n@SUM(A1)", "'\n@SUM(A1)"},
		{"tab before plain negative number", "\t-1234", "\t-1234"},
		{"plain negative number", "-1234", "-1234"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := Result{URL: "https://example.com", Title: tc.cell}
			row, err := csv.NewReader(strings.NewReader(result.CSVRow(nil))).Read()
			require.NoError(t, err)
			require.Equal(t, tc.want, row[titleIndex])
		})
	}
}

func BenchmarkCSVRowLegacy(b *testing.B) {
	result := benchmarkResult()
	scanopts := &ScanOptions{MaxResponseBodySizeToSave: 5000}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = legacyCSVRow(result, scanopts)
	}
}
